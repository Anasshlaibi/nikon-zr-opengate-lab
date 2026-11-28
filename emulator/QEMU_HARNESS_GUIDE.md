# Nikon ZR EXPEED 7 QEMU Emulation Harness Guide

> **STRICTLY EMULATOR ONLY — `DO_NOT_FLASH`**
> Never attach host block devices or attempt to generate physical camera update cards from this harness.

---

## 1. Upstream `WonderLantern/zr-qemu` Architecture (Cloned at `emulator/zr-qemu/`)

The cloned upstream overlay (`emulator/zr-qemu/`) builds a custom **QEMU 10.2.4** binary (`qemu-system-aarch64`) implementing the EXPEED 7 `-machine nikon-zr-lab` board (a QOM subclass of `nikon-z9-lab`):

- **CPU & RAM:** 4x Cortex-A53 (`-smp 4`, `-m 1024M`), booted from the decrypted **MAIN** firmware payload via `-kernel <main_payload.bin>`.
- **Virtual Storage:** DesignWare PCIe + NVMe virtual CFexpress card (`-device nvme,drive=card,serial=WL-ZR-CAPTURE,bus=dw-pcie,addr=0`) backed by a private raw exFAT file (`never` a host physical drive).
- **Synthetic CMOS Input:** `NZ9RAW1` RGGB/u16 generator (`emulator/zr-qemu/tools/make_cmos.py`) defaulting to `6016x4016` 14-bit full-frame geometry — already covering full 3:2 (`6048x4032` / `6000x4000`) sensor readout testing!
- **Host MCU & Lifecycle Stubs:** Python QMP + GDB + QTest observers (`emulator/zr-qemu/tools/run_zr.py`, `tools/zr/probe_zr_mcu.py`, `tools/boot.py`) inject external MCU/battery/lens/key frames without patching guest instructions.
- **Firmware Baseline Note:** Upstream `zr-qemu` profiles are currently fingerprinted for **ZR C1.11** MAIN payload (`88,157,349` bytes, SHA-256 `9ac53c082e1d7cc841c458465c08bb49223b36cf9d381b8206076751d7b42c8f`) plus local captured `--resources`. Porting `ZR__0200.bin` (C2.00) open-gate hooks requires first unpacking/decrypting C2.00's MAIN payload and updating the pinned addresses/profiles.

---

## 2. Building `zr-qemu` Inside WSL2 (`Ubuntu`)

Run these commands inside your WSL2 `Ubuntu` shell (`wsl -d Ubuntu`):

```bash
cd "/mnt/c/Users/HELIOS NEO 16/Documents/framatomos/nikon-zr-opengate-lab/emulator/zr-qemu"

sudo apt-get update && sudo apt-get install -y \
    build-essential ninja-build patch pkg-config python3-venv \
    libglib2.0-dev libpixman-1-dev zlib1g-dev libfdt-dev libjpeg-dev \
    libx265-dev libx264-dev exfatprogs

python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt

# Build QEMU 10.2.4 + nikon-zr-lab overlay on fast ext4 Linux storage:
python tools/build.py --work-dir "$HOME/wonderlantern-zr-build" --jobs 4
```

Run upstream firmware-free unit & pixel checks:
```bash
bash tests/run.sh
```

---

## 3. Running & Dry-Run Validation

### A. Generate Synthetic Full-Frame `6016x4016` CMOS Raw Input
```bash
python tools/make_cmos.py --width 6016 --height 4016 --bits 14 \
    --image /path/to/test.jpg --output .local/zr-14bit.raw
```

### B. Upstream Profile Launcher (`zr-qemu/tools/run_zr.py`)
```bash
python tools/run_zr.py \
    --firmware /path/to/zr-main-payload.bin \
    --resources /path/to/captured-resources \
    --raw .local/zr-14bit.raw \
    --output "$HOME/zr-runs/preview-001" \
    --profile preview   # or main10 / r3d
```

### C. Lab Dry-Run Validator (`emulator/run_zr_qemu.py`)
From Windows or WSL, validate paths and inspect the raw `nikon-zr-lab` QEMU command template:
```powershell
python emulator/run_zr_qemu.py --dry-run
```

---

## 4. Logging Sensor Initialization Registers Safely

1. **QEMU MMIO / NVMe / Sensor Trace Events:** Enable `-d guest_errors,unimp` and `-trace events=...,file=...` (matching `probe_zr_mcu.py`).
2. **GDB Non-Intrusive Breakpoint Logging (`emulator/gdb_sensor_trace.gdb`):**
   - Start QEMU paused (`-S -gdb tcp::1234`) and populate `$SENSOR_WRITE_REG_ADDR` / `$MODE_SWITCH_ADDR` from [GHIDRA_DIFF_GUIDE.md](../analysis/ghidra/GHIDRA_DIFF_GUIDE.md).
   - Attach `gdb-multiarch -x emulator/gdb_sensor_trace.gdb` to log `(reg, val)` writes to `emulator/logs/sensor_init_trace.log`.
3. **Diff `16:9` vs `3:2` Sensor Captures:**
   ```powershell
   python emulator/run_zr_qemu.py --diff-traces emulator/logs/sensor_16x9.log emulator/logs/sensor_3x2.log
   ```
