#!/usr/bin/env bash
# ==============================================================================
# Nikon ZR QEMU (WonderLantern/zr-qemu) WSL2 Build & Self-Test Helper
# STRICTLY EMULATOR ONLY - DO_NOT_FLASH
# ==============================================================================
set -euo pipefail

if [[ "${WSL_DISTRO_NAME:-}" == "ubuntu-noble" ]]; then
    echo "ERROR: Refusing to run in excluded 'ubuntu-noble' coursework distro." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ZR_QEMU_DIR="$SCRIPT_DIR/zr-qemu"
WORK_DIR="${WL_ZR_WORK_DIR:-$HOME/wonderlantern-zr-build}"
VENV_DIR="${WL_ZR_VENV_DIR:-$HOME/wonderlantern-zr-venv}"
JOBS="${JOBS:-4}"

if [[ ! -d "$ZR_QEMU_DIR" ]]; then
    echo "ERROR: zr-qemu not found at $ZR_QEMU_DIR" >&2
    exit 1
fi

echo "=== [DO_NOT_FLASH] Installing WSL2 Ubuntu build dependencies ==="
sudo apt-get update
sudo apt-get install -y \
    build-essential ninja-build patch pkg-config python3-venv \
    libglib2.0-dev libpixman-1-dev zlib1g-dev libfdt-dev libjpeg-dev \
    libx265-dev libx264-dev exfatprogs

cd "$ZR_QEMU_DIR"

if [[ ! -d "$VENV_DIR" ]]; then
    echo "=== Creating Python virtual environment on Linux ext4 ($VENV_DIR) ==="
    python3 -m venv "$VENV_DIR"
fi
# shellcheck disable=SC1091
source "$VENV_DIR/bin/activate"
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

echo "=== Building QEMU 10.2.4 + nikon-zr-lab in $WORK_DIR (jobs=$JOBS) ==="
python tools/build.py --work-dir "$WORK_DIR" --jobs "$JOBS"

echo "=== Running firmware-free zr-qemu device & pixel tests ==="
bash tests/run.sh

echo ""
echo "=== BUILD & FIRMWARE-FREE TESTS PASSED (DO_NOT_FLASH) ==="
echo "Next, once you supply your decrypted ZR MAIN payload and private --resources:"
echo "  1) Generate 6016x4016 14-bit synthetic CMOS input:"
echo "     python tools/make_cmos.py --width 6016 --height 4016 --bits 14 --image /path/to/photo.jpg --output .local/zr-14bit.raw"
echo "  2) Boot native ZR in QEMU:"
echo "     python tools/run_zr.py --firmware /path/to/zr-main-payload.bin --resources /path/to/captures --raw .local/zr-14bit.raw --output \"\$HOME/zr-runs/preview-001\" --profile preview"
