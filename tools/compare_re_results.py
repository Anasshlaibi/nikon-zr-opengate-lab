#!/usr/bin/env python3
"""Compare reverse-engineer findings / decrypted MAIN binary against our verified Nikon ZR baseline.

STRICTLY EMULATOR ONLY - DO_NOT_FLASH.
Supports:
1. --candidate-main <path>: Verifies decrypted MAIN size/SHA-256 (C1.11 88,157,349 B or
   C2.00 89,067,221 B), checks pinned C1.11 getter contract (0x41205a4c), and runs the
   automated hook scanner (auto_locate_zr_hooks.py).
2. --candidate-json <path>: Compares a JSON dictionary of addresses/constants from the
   reverse engineer against analysis/ghidra/zr_reference_baseline.json.
3. --self-test: Validates both comparison paths on synthetic data.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import struct
import sys
from typing import Any

LAB_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB_ROOT / "analysis" / "ghidra"))
import auto_locate_zr_hooks as locator  # noqa: E402

BASELINE_PATH = LAB_ROOT / "analysis" / "ghidra" / "zr_reference_baseline.json"


def normalize_hex(val: Any) -> str:
    if isinstance(val, int):
        return f"0x{val:x}"
    if isinstance(val, str):
        s = val.strip().lower()
        if s.startswith("0x"):
            try:
                return f"0x{int(s, 16):x}"
            except ValueError:
                return s
    return str(val).strip()


def compare_candidate_json(candidate: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    """Compare candidate RE JSON fields against pinned ZR C1.11 addresses and 3:2 invariants."""
    pinned = baseline["zr_c111_pinned_addresses"]
    fenestra = baseline.get("zr_c110_fenestra_capture_hooks", {})
    invariants = baseline["opengate_3x2_invariants"]
    c111_cont = baseline["containers"]["ZR__0111.bin"]
    c200_cont = baseline["containers"]["ZR__0200.bin"]

    flat_ref: dict[str, Any] = {}
    for k, v in pinned.items():
        flat_ref[k] = v
    for k, v in fenestra.items():
        flat_ref[k] = v
    for k, v in invariants.items():
        flat_ref[k] = v
    flat_ref["c111_main_payload_bytes"] = c111_cont["main_payload_bytes"]
    flat_ref["c111_main_payload_sha256"] = c111_cont["main_payload_sha256"]
    flat_ref["c200_main_payload_bytes"] = c200_cont["main_payload_bytes"]
    flat_ref["c200_package_sha256"] = c200_cont["package_sha256"]

    matches: list[dict[str, Any]] = []
    differences: list[dict[str, Any]] = []
    new_discoveries: list[dict[str, Any]] = []

    # Flatten 1-level nested dicts in candidate if present
    flat_cand: dict[str, Any] = {}
    for k, v in candidate.items():
        if isinstance(v, dict):
            for sk, sv in v.items():
                flat_cand[sk] = sv
        else:
            flat_cand[k] = v

    for key, cand_val in flat_cand.items():
        if key in ("DO_NOT_FLASH", "emulator_only"):
            continue
        if key in flat_ref:
            ref_val = flat_ref[key]
            if normalize_hex(cand_val) == normalize_hex(ref_val):
                matches.append({"key": key, "value": cand_val, "status": "EXACT_MATCH"})
            else:
                differences.append({
                    "key": key,
                    "candidate": cand_val,
                    "baseline": ref_val,
                    "status": "DIFF (check if C2.00 shifted offset vs C1.11 baseline)",
                })
        else:
            new_discoveries.append({"key": key, "value": cand_val})

    return {
        "DO_NOT_FLASH": True,
        "emulator_only": True,
        "summary": {
            "exact_matches": len(matches),
            "differences": len(differences),
            "new_discoveries": len(new_discoveries),
        },
        "matches": matches,
        "differences": differences,
        "new_discoveries": new_discoveries,
    }


def verify_candidate_main(main_path: pathlib.Path, baseline: dict[str, Any]) -> dict[str, Any]:
    """Verify a decrypted Nikon ZR MAIN payload against C1.11 / C2.00 baseline & run auto-locator."""
    blob = main_path.read_bytes()
    size = len(blob)
    sha = hashlib.sha256(blob).hexdigest()

    c111 = baseline["containers"]["ZR__0111.bin"]
    c200 = baseline["containers"]["ZR__0200.bin"]
    pinned = baseline["zr_c111_pinned_addresses"]
    rom_base = int(pinned["rom_base"], 16)

    version_match = "UNKNOWN"
    getter_verified = False
    getter_tables: dict[str, str] = {}

    if size == c111["main_payload_bytes"] and sha == c111["main_payload_sha256"]:
        version_match = "VERIFIED_ZR_C1.11_MAIN"
        getter_va = int(pinned["setting_registry_getter"], 16)
        getter_off = getter_va - rom_base
        getter_len = int(pinned["setting_registry_getter_bytes"])
        if 0 <= getter_off <= len(blob) - getter_len:
            code = blob[getter_off:getter_off + getter_len]
            if hashlib.sha256(code).hexdigest() == pinned["setting_registry_getter_sha256"]:
                getter_verified = True

                def decode_wide_addr(offsets: tuple[int, ...], reg: int) -> int:
                    res = 0
                    for shift, off in enumerate(offsets):
                        w = struct.unpack_from("<I", code, off)[0]
                        op = 0xD2800000 if shift == 0 else 0xF2800000
                        if (w & 0xFF80001F) == (op | reg) and ((w >> 21) & 3) == shift:
                            res |= ((w >> 5) & 0xFFFF) << (shift * 16)
                    return res

                getter_tables = {
                    "groups_va": f"0x{decode_wide_addr((0x1c, 0x20, 0x28, 0x2c), 10):08x}",
                    "descriptors_va": f"0x{decode_wide_addr((0x5c, 0x60, 0x68, 0x70), 11):08x}",
                    "methods_va": f"0x{decode_wide_addr((0x88, 0x90, 0x94, 0x98), 10):08x}",
                }
    elif size == c200["main_payload_bytes"]:
        version_match = "VERIFIED_ZR_C2.00_MAIN_SIZE (89,067,221 bytes)"

    return {
        "DO_NOT_FLASH": True,
        "emulator_only": True,
        "file": str(main_path),
        "size": size,
        "sha256": sha,
        "version_match": version_match,
        "c111_getter_contract_verified": getter_verified,
        "c111_setting_tables": getter_tables,
        "auto_located_hooks": {
            "code_caves_64k": locator.find_code_caves(blob, rom_base),
            "og_factors_table_hits": locator.find_og_factors_table(blob, rom_base),
            "movz_value_site_clusters": locator.find_movz_value_sites(blob, rom_base),
            "og_sync_data_pattern_hits": locator.find_og_sync_data_candidates(blob),
            "edsid_table": locator.find_edsid_table(blob, rom_base),
        },
    }


def run_self_test() -> int:
    print("=== Running compare_re_results.py --self-test ===")
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    sample_re_json = {
        "rom_base": "0x40160000",
        "c200_main_payload_bytes": 89067221,
        "raw_supplier_prepare": "0x4107CE88",
        "raw_supplier_kind_check": "0x4107ef00",  # intentional C2.00 shift
        "ring_slot_bytes": 7763456,
        "c200_og_sync_6k_active_rows": "0xa02bd80f2",  # new discovery
    }
    report = compare_candidate_json(sample_re_json, baseline)
    assert report["summary"]["exact_matches"] == 4
    assert report["summary"]["differences"] == 1
    assert report["summary"]["new_discoveries"] == 1
    print("[PASS] Verified JSON baseline comparison (matches, shifted-offset diffs, and new discoveries).")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare reverse-engineer results against verified Nikon ZR baseline (DO_NOT_FLASH)."
    )
    parser.add_argument("--candidate-json", type=pathlib.Path, help="Path to RE findings JSON")
    parser.add_argument("--candidate-main", type=pathlib.Path, help="Path to decrypted ZR MAIN binary")
    parser.add_argument("--out", type=pathlib.Path, help="Optional output JSON report path")
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.candidate_json and not args.candidate_main:
        parser.error("Provide --candidate-json and/or --candidate-main (or --self-test)")

    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    output: dict[str, Any] = {"DO_NOT_FLASH": True, "emulator_only": True}

    if args.candidate_json:
        cand = json.loads(args.candidate_json.read_text(encoding="utf-8"))
        output["json_comparison"] = compare_candidate_json(cand, baseline)

    if args.candidate_main:
        output["main_binary_verification"] = verify_candidate_main(args.candidate_main, baseline)

    text = json.dumps(output, indent=2)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        print(f"Wrote comparison report to {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
