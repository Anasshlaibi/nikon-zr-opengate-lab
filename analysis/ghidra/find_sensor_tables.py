#!/usr/bin/env python3
"""Binary dimension-pair & string scanner for unpacked Nikon ZR EXPEED 7 RTOS images.

Scans unpacked RTOS binaries (or PyGhidra memory exports) for 3:2 vs 16:9 sensor
readout tables, DMA stride constants, and codec/UI strings for Ghidra bookmarking.
STRICTLY EMULATOR ONLY - DO_NOT_FLASH.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import struct
import sys
from typing import Any

TARGET_PAIRS: list[tuple[int, int, str]] = [
    (6048, 4032, "6K_3x2_NATIVE_ACTIVE (z63patch open-gate)"),
    (6000, 4000, "6K_3x2_NORMALIZED (target open-gate)"),
    (6048, 3402, "6K_16x9_STOCK_ACTIVE"),
    (6000, 3376, "6K_16x9_NORMALIZED"),
    (4032, 2688, "4K_3x2_OVERSAMPLED (z63patch 4K open-gate)"),
    (3840, 2160, "4K_UHD_16x9_STOCK"),
    (5376, 3024, "5.4K_16x9_STOCK"),
]

TARGET_STRINGS: list[bytes] = [
    b"N-RAW",
    b"TicoRAW",
    b"R3D",
    b"REDCODE",
    b"NEV",
    b"6048",
    b"6000",
    b"4032",
    b"4000",
    b"3402",
    b"SLVS",
    b"Open Gate",
]


def scan_dimension_pairs(
    blob: bytes, base_addr: int = 0, max_gap_bytes: int = 12
) -> list[dict[str, Any]]:
    """Find little-endian uint16 and uint32 (width, height) pairs within struct fields."""
    hits: list[dict[str, Any]] = []
    seen: set[tuple[int, str, str]] = set()

    for w, h, label in TARGET_PAIRS:
        # Check uint16 pairs with gap 0..max_gap_bytes (step 2)
        w16 = struct.pack("<H", w)
        h16 = struct.pack("<H", h)
        pos = 0
        while True:
            idx = blob.find(w16, pos)
            if idx == -1:
                break
            for gap in range(0, max_gap_bytes + 1, 2):
                h_off = idx + 2 + gap
                if h_off + 2 <= len(blob) and blob[h_off:h_off + 2] == h16:
                    key = (idx, "u16", label)
                    if key not in seen:
                        seen.add(key)
                        hits.append({
                            "file_offset": f"0x{idx:08x}",
                            "ghidra_addr": f"0x{base_addr + idx:08x}",
                            "encoding": f"u16_le (gap={gap}B)",
                            "width": w,
                            "height": h,
                            "label": label,
                            "context_hex": blob[max(0, idx - 8):idx + 24].hex(),
                        })
            pos = idx + 2

        # Check uint32 pairs with gap 0..max_gap_bytes (step 4)
        w32 = struct.pack("<I", w)
        h32 = struct.pack("<I", h)
        pos = 0
        while True:
            idx = blob.find(w32, pos)
            if idx == -1:
                break
            for gap in range(0, max_gap_bytes + 1, 4):
                h_off = idx + 4 + gap
                if h_off + 4 <= len(blob) and blob[h_off:h_off + 4] == h32:
                    key = (idx, "u32", label)
                    if key not in seen:
                        seen.add(key)
                        hits.append({
                            "file_offset": f"0x{idx:08x}",
                            "ghidra_addr": f"0x{base_addr + idx:08x}",
                            "encoding": f"u32_le (gap={gap}B)",
                            "width": w,
                            "height": h,
                            "label": label,
                            "context_hex": blob[max(0, idx - 8):idx + 24].hex(),
                        })
            pos = idx + 4

    hits.sort(key=lambda x: int(x["file_offset"], 16))
    return hits


def scan_strings(blob: bytes, base_addr: int = 0) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for needle in TARGET_STRINGS:
        pos = 0
        while True:
            idx = blob.find(needle, pos)
            if idx == -1:
                break
            hits.append({
                "file_offset": f"0x{idx:08x}",
                "ghidra_addr": f"0x{base_addr + idx:08x}",
                "string": needle.decode("ascii", errors="replace"),
            })
            pos = idx + len(needle)
    hits.sort(key=lambda x: int(x["file_offset"], 16))
    return hits


def run_self_test() -> int:
    print("=== Running find_sensor_tables.py --self-test ===")
    synthetic = bytearray(b"\x00" * 64)
    # 1. Adjacent u16 6048x3402 at 0x40
    synthetic[0x40:0x44] = struct.pack("<HH", 6048, 3402)
    # 2. Padded u16 6000x4000 with 2-byte field gap at 0x80
    synthetic[0x80:0x86] = struct.pack("<HHH", 6000, 0x0001, 4000)
    # 3. Adjacent u32 6048x4032 at 0xC0
    synthetic[0xC0:0xC8] = struct.pack("<II", 6048, 4032)
    # 4. String anchors
    synthetic.extend(b"\x00R3D NE\x00N-RAW\x00")

    pair_hits = scan_dimension_pairs(bytes(synthetic), base_addr=0x80000000)
    str_hits = scan_strings(bytes(synthetic), base_addr=0x80000000)

    found_labels = {h["label"] for h in pair_hits}
    assert "6K_16x9_STOCK_ACTIVE" in found_labels
    assert "6K_3x2_NORMALIZED (target open-gate)" in found_labels
    assert "6K_3x2_NATIVE_ACTIVE (z63patch open-gate)" in found_labels
    found_strs = {s["string"] for s in str_hits}
    assert {"R3D", "N-RAW"}.issubset(found_strs)

    print(f"[PASS] Detected {len(pair_hits)} synthetic dimension pairs and {len(str_hits)} string anchors.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan unpacked Nikon ZR RTOS binary for 3:2 / 16:9 sensor tables."
    )
    parser.add_argument("--input", type=pathlib.Path, help="Path to unpacked RTOS binary")
    parser.add_argument(
        "--base-addr",
        type=lambda s: int(s, 0),
        default=0,
        help="Ghidra load base address in hex (e.g. 0x80000000)",
    )
    parser.add_argument("--out", type=pathlib.Path, help="Optional JSON output path")
    parser.add_argument("--self-test", action="store_true", help="Run built-in synthetic test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.input or not args.input.exists():
        print("ERROR: Provide an existing --input unpacked RTOS binary.", file=sys.stderr)
        return 1

    blob = args.input.read_bytes()
    result = {
        "DO_NOT_FLASH": True,
        "emulator_only": True,
        "input": str(args.input),
        "base_addr": f"0x{args.base_addr:08x}",
        "dimension_pair_candidates": scan_dimension_pairs(blob, args.base_addr),
        "string_anchors": scan_strings(blob, args.base_addr),
    }
    text = json.dumps(result, indent=2)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        print(f"Wrote {len(result['dimension_pair_candidates'])} candidates to {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
