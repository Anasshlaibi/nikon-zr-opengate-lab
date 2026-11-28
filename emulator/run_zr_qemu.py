#!/usr/bin/env python3
"""Safe QEMU launch validator and sensor register trace differ for Nikon ZR.

STRICTLY EMULATOR ONLY - DO_NOT_FLASH.
Aligned with WonderLantern/zr-qemu (-machine nikon-zr-lab, -kernel MAIN payload,
1024M RAM, 4x Cortex-A53 SMP, DesignWare PCIe NVMe virtual card).

Safety guards:
- Defaults to --dry-run (prints validated command without executing).
- Refuses any host physical disk/block device paths (/dev/sd*, /dev/nvme*, \\\\.\\PhysicalDrive*).
- Parses and diffs captured 16:9 vs 3:2 sensor register write logs.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import shutil
import subprocess
import sys

FORBIDDEN_DEVICE_PATTERNS = (
    "/dev/sd",
    "/dev/nvme",
    "/dev/disk",
    "\\\\.\\physicaldrive",
)

TRACE_LINE_RE = re.compile(
    r"SENSOR_WRITE\s+reg=(0x[0-9a-fA-F]+|\d+)\s+val=(0x[0-9a-fA-F]+|\d+)"
)


def assert_safe_path(path_str: str, label: str) -> None:
    lowered = path_str.strip().lower()
    for pat in FORBIDDEN_DEVICE_PATTERNS:
        if lowered.startswith(pat):
            raise ValueError(
                f"DO_NOT_FLASH / SAFETY ABORT: {label} cannot reference host block device '{path_str}'"
            )


def build_qemu_command(
    qemu_bin: str,
    machine: str,
    main_firmware: pathlib.Path,
    cfexpress_img: pathlib.Path,
    uart_log: pathlib.Path,
    gdb_port: int,
) -> list[str]:
    assert_safe_path(str(main_firmware), "main_firmware")
    assert_safe_path(str(cfexpress_img), "cfexpress_img")

    machine_props = (
        f"{machine},nor-model=on,pcie-link-diagnostic-mask=4,"
        "pcie-dbi-model=on,pcie-ram-dma-input=on,pcie-image-ram-dma-input=on,pcie-intx-model=on"
    )

    return [
        qemu_bin,
        "-M",
        machine_props,
        "-kernel",
        main_firmware.as_posix(),
        "-smp",
        "4",
        "-m",
        "1024M",
        "-display",
        "none",
        "-serial",
        f"file:{uart_log.as_posix()}",
        "-drive",
        f"file={cfexpress_img.as_posix()},if=none,id=card,format=raw",
        "-device",
        "nvme,drive=card,serial=WL-ZR-CAPTURE,bus=dw-pcie,addr=0",
        "-gdb",
        f"tcp::{gdb_port}",
        "-S",
        "-no-reboot",
        "-d",
        "guest_errors,unimp",
        "-D",
        "emulator/logs/qemu_guest_errors.log",
    ]


def parse_sensor_trace(path: pathlib.Path) -> list[tuple[int, int]]:
    writes: list[tuple[int, int]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = TRACE_LINE_RE.search(line)
        if m:
            writes.append((int(m.group(1), 0), int(m.group(2), 0)))
    return writes


def diff_sensor_traces(baseline_path: pathlib.Path, opengate_path: pathlib.Path) -> int:
    base = dict(parse_sensor_trace(baseline_path))
    og = dict(parse_sensor_trace(opengate_path))
    all_regs = sorted(set(base) | set(og))
    diffs = []
    for reg in all_regs:
        v_base = base.get(reg)
        v_og = og.get(reg)
        if v_base != v_og:
            diffs.append((reg, v_base, v_og))

    print(f"Compared {len(all_regs)} unique registers: {len(diffs)} differences")
    for reg, vb, vo in diffs:
        sb = f"0x{vb:04x}" if vb is not None else "MISSING"
        so = f"0x{vo:04x}" if vo is not None else "MISSING"
        print(f"  reg=0x{reg:04x}: baseline_16x9={sb}  ->  opengate_3x2={so}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Nikon ZR EXPEED 7 QEMU Harness (EMULATOR ONLY - DO_NOT_FLASH)"
    )
    parser.add_argument("--qemu-bin", default="qemu-system-aarch64")
    parser.add_argument("--machine", default="nikon-zr-lab")
    parser.add_argument(
        "--main-firmware",
        type=pathlib.Path,
        default=pathlib.Path("firmware/unpacked/expeed7_rtos.bin"),
        help="Decrypted ZR MAIN payload passed to -kernel (matching zr-qemu)",
    )
    parser.add_argument(
        "--cfexpress-img", type=pathlib.Path, default=pathlib.Path("emulator/cfexpress.img")
    )
    parser.add_argument(
        "--uart-log", type=pathlib.Path, default=pathlib.Path("emulator/logs/zr_rtos_uart.log")
    )
    parser.add_argument("--gdb-port", type=int, default=1234)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Validate configuration and print QEMU command without launching",
    )
    parser.add_argument(
        "--launch",
        action="store_true",
        help="Actually invoke QEMU (prefer zr-qemu/tools/run_zr.py inside WSL2 Ubuntu)",
    )
    parser.add_argument(
        "--diff-traces",
        nargs=2,
        type=pathlib.Path,
        metavar=("BASELINE_16X9_LOG", "OPENGATE_3X2_LOG"),
        help="Compare two captured GDB/MMIO sensor register trace logs",
    )
    args = parser.parse_args()

    print("[SAFETY] EMULATOR ONLY - DO_NOT_FLASH enforced.")

    if args.diff_traces:
        return diff_sensor_traces(args.diff_traces[0], args.diff_traces[1])

    zr_qemu_dir = pathlib.Path("emulator/zr-qemu")
    cmd = build_qemu_command(
        args.qemu_bin,
        args.machine,
        args.main_firmware,
        args.cfexpress_img,
        args.uart_log,
        args.gdb_port,
    )

    missing = [str(p) for p in (args.main_firmware, args.cfexpress_img) if not p.exists()]
    qemu_found = shutil.which(args.qemu_bin) is not None

    print(f"Upstream zr-qemu cloned: {zr_qemu_dir.exists()} ({zr_qemu_dir})")
    print("QEMU Command Template (aligned with WonderLantern/zr-qemu):")
    print("  " + " ".join(cmd))
    print(f"QEMU Binary Available on Host PATH: {qemu_found}")
    if missing:
        print("Missing BYOF/virtual-disk inputs (expected before decrypt/unpack & WSL setup):")
        for m in missing:
            print(f"  - {m}")

    if not args.launch or args.dry_run:
        print("[DRY-RUN] Validation complete; QEMU was not launched.")
        return 0

    if not qemu_found:
        print(
            f"ERROR: '{args.qemu_bin}' not found on PATH. Build & run WonderLantern/zr-qemu inside WSL2 Ubuntu.",
            file=sys.stderr,
        )
        return 1
    if missing:
        print("ERROR: Cannot launch QEMU with missing BYOF/disk files.", file=sys.stderr)
        return 1

    args.uart_log.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(cmd, check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
