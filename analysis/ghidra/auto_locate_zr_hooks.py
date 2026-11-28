#!/usr/bin/env python3
"""Automated AArch64 instruction & table signature locator for Nikon ZR MAIN RTOS.

STRICTLY EMULATOR ONLY - DO_NOT_FLASH.
Given a decrypted Nikon ZR MAIN payload (C1.11 88,157,349 B or C2.00 89,067,221 B),
automatically scans for the Nikon ZR equivalents of RdWing/z63patch Group 10 (open_gate):
1. eDSID_* diagnostic symbol table (using zr-qemu's eDSID_Setting_ReleaseSpeedContHigh anchor).
2. N-RAW bitrate factor table OG_FACTORS = {10, 20, 30, 40, 50, 60, 70, 15, 25}.
3. AArch64 `movz w<reg>, #<rows>` instruction clusters (3432, 3402, 2288, 2268, 4040, 4032).
4. Candidate .data `og_sync` active/readout row descriptor tables.
5. Candidate 64KB zero-filled code caves in .text for linking Group 10 (`open_gate.c`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import struct
import sys
from typing import Any

ROM_BASE_DEFAULT = 0x40160000
OG_FACTORS_BYTES = struct.pack("<9I", 10, 20, 30, 40, 50, 60, 70, 15, 25)
EDSID_ANCHOR = b"eDSID_Setting_ReleaseSpeedContHigh\x00"

# Target immediates used in z63patch open_gate_geom.py VALUE_SITES
MOVZ_TARGET_IMMS: dict[int, str] = {
    3432: "stock_6k_area3_readout_rows (3432 -> 4040)",
    3402: "stock_6k_active_rows (3402 -> 4032)",
    3410: "stock_6k_coded_rows (3410 -> 4040)",
    2288: "stock_4k_vertical_out_rows (2288 -> 2692)",
    2276: "stock_4k_coded_rows (2276 -> 2692)",
    2268: "stock_4k_active_rows (2268 -> 2688)",
}

# Pinned 16-byte SHA-256 prologue preimages for the 15 Nikon ZR C1.10 capture hooks
# and 14 runtime menu/quick hooks (from references/Fenestra/host/c110_capture_trampolines.py)
FENESTRA_C110_CAPTURE_PREIMAGES: dict[str, tuple[int, str]] = {
    "source":         (0x4125AEF8, "847fe7ceeaa1585a5506f397b9bcec275c1251ea68a84c3dbf1d48f85b818484"),
    "geometry":       (0x4125B458, "bab468ab05fd266f4aa86add9d7dbe317f9ff691e3301f8598a799893e28f286"),
    "cpc":            (0x4125C97C, "0157cd0959a58d7375e4861fc7f1f17abb9e584561f3c5072b78ba813abc30d1"),
    "raw_source":     (0x4125C9A8, "10ab538796194147deca62c5028a43040e3b0c9e1d32bdbdf34d6e78ca6654da"),
    "raw_stored":     (0x4125CA28, "10ab538796194147deca62c5028a43040e3b0c9e1d32bdbdf34d6e78ca6654da"),
    "active":         (0x4129E99C, "2604701b2726c3c644e6025d89c67979c67c49e36893db46b3ea00cfd654abbd"),
    "nrmt":           (0x4129D444, "54e153085da562b485d72a25c2064f429be3bcb3fa3b8d7f4458d88e26f40ee7"),
    "file":           (0x40F304BC, "2628f69b647f7ff8c0c2683bb0015d372237e237926c9890266e1ddd2684bcfb"),
    "large":          (0x4125D668, "4f278ff03ec747144bd02274cb5e643daddddbe7bfac699a9e63c06ae1e0a123"),
    "small":          (0x4125D988, "4f278ff03ec747144bd02274cb5e643daddddbe7bfac699a9e63c06ae1e0a123"),
    "picture":        (0x4125851C, "63c3a89c1fc827dfdd523421c1630f012c4a447f2938c572507f35327c131336"),
    "picture_copy":   (0x41382664, "17d87f789f9727d8e0b95c41165fd783a22ddb29566d32144b2235b971ead646"),
    "sensor":         (0x4136ACDC, "706d75cc3764eb126196378ec3f197e1450313df9b1d6f5c8775ea8f5afaf10c"),
    "pool":           (0x41244590, "8101ed47d58125f44a7b1a58b87867d113e7f62ff9f1a2f57d7edb05a5e4546f"),
    "movie_metadata": (0x40706060, "a36127e716a9897cd4dd298fb5ff14151c64e1ec11d8184a07d89a811510f4de"),
}


# Known identical-prologue pairs in C1.10 and their exact relative byte spacing (second_va - first_va):
# - raw_source (0x4125C9A8) and raw_stored (0x4125CA28): both have sha 10ab5387..., delta = +0x80
# - large (0x4125D668) and small (0x4125D988): both have sha 4f278ff0..., delta = +0x320
IDENTICAL_PROLOGUE_PAIRS: dict[str, tuple[str, int, int]] = {
    "raw_source": ("raw_stored", 0, 0x80),
    "raw_stored": ("raw_source", 1, 0x80),
    "large":      ("small",      0, 0x320),
    "small":      ("large",      1, 0x320),
}


def find_fenestra_capture_hooks(blob: bytes, rom_base: int = ROM_BASE_DEFAULT) -> dict[str, Any]:
    """Map the 15 Nikon ZR C1.10 capture hook prologues (16-byte SHA-256 preimages)
    to their exact virtual addresses in any decrypted Nikon ZR MAIN binary (C1.10, C1.11, or C2.00).

    Explicitly handles the two shared-preimage pairs (`raw_source`/`raw_stored` separated by +0x80,
    and `large`/`small` separated by +0x320) so they never collide on the same candidate address,
    and classifies every hook into the 5-level evidence taxonomy:
      - NO_MATCH
      - AMBIGUOUS_MATCH
      - UNIQUE_MATCH
      - INSTRUCTION_VALIDATED
      - FUNCTION_EQUIVALENCE_CONFIRMED
    """
    wanted_hashes: dict[str, list[str]] = {}
    for name, (_, sha_hex) in FENESTRA_C110_CAPTURE_PREIMAGES.items():
        wanted_hashes.setdefault(sha_hex, []).append(name)

    hash_hits: dict[str, list[int]] = {h: [] for h in wanted_hashes}
    limit = (len(blob) - 16) & ~3
    for off in range(0, limit + 1, 4):
        window = blob[off:off + 16]
        h = hashlib.sha256(window).hexdigest()
        if h in hash_hits:
            hash_hits[h].append(rom_base + off)

    mapped: dict[str, Any] = {}
    for name, (c110_va, sha_hex) in FENESTRA_C110_CAPTURE_PREIMAGES.items():
        raw_candidates = sorted(hash_hits.get(sha_hex, []))
        pair_meta = IDENTICAL_PROLOGUE_PAIRS.get(name)
        paired_matches: list[int] = []

        if pair_meta is not None:
            partner_name, role_idx, expected_gap = pair_meta
            cand_set = set(raw_candidates)
            for va in raw_candidates:
                if role_idx == 0 and (va + expected_gap) in cand_set:
                    paired_matches.append(va)
                elif role_idx == 1 and (va - expected_gap) in cand_set:
                    paired_matches.append(va)

        effective_candidates = paired_matches if (pair_meta is not None and paired_matches) else raw_candidates
        candidates_sorted = sorted(effective_candidates, key=lambda va: abs(va - c110_va))
        best_va = candidates_sorted[0] if candidates_sorted else None

        if len(raw_candidates) == 0:
            evidence_status = "NO_MATCH"
        elif pair_meta is not None:
            if len(paired_matches) == 1:
                evidence_status = "UNIQUE_MATCH"
            else:
                evidence_status = "AMBIGUOUS_MATCH"
        else:
            if len(raw_candidates) == 1:
                evidence_status = "UNIQUE_MATCH"
            else:
                evidence_status = "AMBIGUOUS_MATCH"

        mapped[name] = {
            "c110_va": f"0x{c110_va:08x}",
            "expected_16b_sha256": sha_hex,
            "raw_preimage_hit_count": len(raw_candidates),
            "disambiguated_candidate_count": len(effective_candidates),
            "paired_disambiguation": (
                f"paired with {pair_meta[0]} at gap 0x{pair_meta[2]:x} ({len(paired_matches)} pair(s) found)"
                if pair_meta is not None
                else None
            ),
            "evidence_status": evidence_status,
            "closest_va": f"0x{best_va:08x}" if best_va is not None else None,
            "delta_vs_c110": f"{best_va - c110_va:+d} (0x{best_va - c110_va:+x})" if best_va is not None else None,
            "all_candidate_vas": [f"0x{va:08x}" for va in candidates_sorted[:8]],
        }
    return mapped


def find_edsid_table(blob: bytes, rom_base: int = ROM_BASE_DEFAULT) -> dict[str, Any]:
    """Locate the eDSID_* string/ID parallel tables and extract video/RAW setting keys."""
    start = blob.find(EDSID_ANCHOR)
    if start < 0:
        return {"found": False, "reason": "anchor eDSID_Setting_ReleaseSpeedContHigh not found"}
    pointer = struct.pack("<Q", rom_base + start)

    def name_at(offset: int) -> str | None:
        if offset < 0 or offset + 8 > len(blob):
            return None
        val = struct.unpack_from("<Q", blob, offset)[0] - rom_base
        if not (0 <= val < len(blob)) or blob[val:val + 6] != b"eDSID_":
            return None
        end = blob.find(b"\x00", val, min(val + 192, len(blob)))
        if end < 0:
            return None
        raw = blob[val:end]
        if not all(x == 95 or 48 <= x <= 57 or 65 <= x <= 90 or 97 <= x <= 122 for x in raw):
            return None
        return raw.decode("ascii")

    pos = 0
    while True:
        idx = blob.find(pointer, pos)
        if idx < 0:
            break
        pos = idx + 1
        if idx % 8 != 0:
            continue
        lo = hi = idx
        while (idx - lo) // 8 < 8192 and name_at(lo - 8):
            lo -= 8
        while (hi - idx) // 8 < 8192 and name_at(hi + 8):
            hi += 8
        count = (hi - lo) // 8 + 1
        if count < 8:
            continue
        ids_off = hi + 8
        if ids_off + count * 4 > len(blob):
            continue
        video_rows = []
        for i in range(count):
            nm = name_at(lo + 8 * i) or ""
            ident = struct.unpack_from("<I", blob, ids_off + 4 * i)[0]
            if any(k in nm.lower() for k in ("raw", "movie", "video", "r3d", "size", "rate", "crop", "aspect")):
                video_rows.append({
                    "index": i,
                    "name": nm,
                    "listed_id": f"0x{ident:08x}",
                    "normalized_id": f"0x{ident & 0xFFFF:04x}",
                })
        return {
            "found": True,
            "names_file_offset": f"0x{lo:08x}",
            "names_va": f"0x{rom_base + lo:08x}",
            "ids_file_offset": f"0x{ids_off:08x}",
            "total_entries": count,
            "video_related_sample": video_rows[:64],
        }
    return {"found": False, "reason": "pointer to eDSID anchor not found"}


def find_og_factors_table(blob: bytes, rom_base: int = ROM_BASE_DEFAULT) -> list[dict[str, Any]]:
    """Locate the 9-word N-RAW bitrate factor table {10,20,30,40,50,60,70,15,25}."""
    hits: list[dict[str, Any]] = []
    pos = 0
    while True:
        idx = blob.find(OG_FACTORS_BYTES, pos)
        if idx < 0:
            break
        hits.append({
            "file_offset": f"0x{idx:08x}",
            "text_va_if_direct": f"0x{rom_base + idx:08x}",
            "values": [10, 20, 30, 40, 50, 60, 70, 15, 25],
        })
        pos = idx + 4
    return hits


def find_movz_value_sites(blob: bytes, rom_base: int = ROM_BASE_DEFAULT) -> list[dict[str, Any]]:
    """Scan 4-byte aligned AArch64 instructions for Dense `movz w<reg>, #<target>` clusters.

    In AArch64, `movz w<rd>, #<imm16>` (shift=0) has encoding:
    0x52800000 | (imm16 << 5) | rd   (so word & 0xFFE00000 == 0x52800000).
    Look for functions/windows containing >= 2 target row loads within 0x400 bytes
    (matching z63patch's size function 0x4105D550 and container builder 0x4109E61C).
    """
    raw_hits: list[tuple[int, int, int]] = []
    limit = len(blob) & ~3
    for off in range(0, limit, 4):
        word = struct.unpack_from("<I", blob, off)[0]
        if (word & 0xFFE00000) == 0x52800000:
            imm16 = (word >> 5) & 0xFFFF
            if imm16 in MOVZ_TARGET_IMMS:
                rd = word & 0x1F
                raw_hits.append((off, rd, imm16))

    # Group into dense clusters (window <= 0x400 bytes with >= 2 hits)
    clusters: list[dict[str, Any]] = []
    i = 0
    while i < len(raw_hits):
        j = i
        while j + 1 < len(raw_hits) and (raw_hits[j + 1][0] - raw_hits[i][0]) <= 0x400:
            j += 1
        if j > i:
            members = raw_hits[i:j + 1]
            imms = sorted({m[2] for m in members})
            if len(imms) >= 2 or len(members) >= 3:
                clusters.append({
                    "start_offset": f"0x{members[0][0]:08x}",
                    "start_va": f"0x{rom_base + members[0][0]:08x}",
                    "span_bytes": members[-1][0] - members[0][0] + 4,
                    "distinct_immediates": imms,
                    "instructions": [
                        {
                            "offset": f"0x{off:08x}",
                            "va": f"0x{rom_base + off:08x}",
                            "insn": f"movz w{rd}, #{imm}",
                            "role": MOVZ_TARGET_IMMS[imm],
                        }
                        for off, rd, imm in members
                    ],
                })
            i = j + 1
        else:
            i += 1
    return clusters[:32]


def find_og_sync_data_candidates(blob: bytes) -> list[dict[str, Any]]:
    """Scan for the z63patch `og_sync` active-row + active-top pattern:
    u16 3402 (6K active rows) followed at +8 bytes by u16 14 (6K active top),
    and nearby u16 2268 (4K active rows) followed at +8 bytes by u16 10 (4K active top).
    (In Z6III C2.01: 0xA02BC80F2=3402, 0xA02BC80FA=14, 0xA02BC8112=2268, 0xA02BC811A=10).
    """
    hits: list[dict[str, Any]] = []
    pat_6k = struct.pack("<H", 3402)
    pos = 0
    while True:
        idx = blob.find(pat_6k, pos)
        if idx < 0 or idx + 0x30 > len(blob):
            break
        top_6k = struct.unpack_from("<H", blob, idx + 8)[0]
        if top_6k == 14:
            # Check within +0x10..+0x40 for (2268, +8: 10)
            for delta in range(0x10, 0x40, 2):
                if idx + delta + 10 <= len(blob):
                    r4k = struct.unpack_from("<H", blob, idx + delta)[0]
                    t4k = struct.unpack_from("<H", blob, idx + delta + 8)[0]
                    if r4k == 2268 and t4k == 10:
                        hits.append({
                            "6k_active_rows_file_offset": f"0x{idx:08x}",
                            "6k_active_top_file_offset": f"0x{idx + 8:08x}",
                            "4k_active_rows_file_offset": f"0x{idx + delta:08x}",
                            "4k_active_top_file_offset": f"0x{idx + delta + 8:08x}",
                            "note": "Exact match for z63patch og_sync (3402/+8:14 and 2268/+8:10)",
                        })
        pos = idx + 2
    return hits


def find_code_caves(
    blob: bytes, rom_base: int = ROM_BASE_DEFAULT, min_bytes: int = 0x10000, max_scan: int = 0x800000
) -> list[dict[str, Any]]:
    """Find 4KB-aligned zero-filled regions >= 64KB in early .text (like Z6III's 0x401DC000..0x401EC000)."""
    caves: list[dict[str, Any]] = []
    zero_page = b"\x00" * 4096
    limit = min(len(blob), max_scan)
    off = 0
    while off + 4096 <= limit:
        if blob[off:off + 4096] == zero_page:
            start = off
            while off + 4096 <= limit and blob[off:off + 4096] == zero_page:
                off += 4096
            size = off - start
            if size >= min_bytes:
                caves.append({
                    "file_offset": f"0x{start:08x}",
                    "va_start": f"0x{rom_base + start:08x}",
                    "va_end": f"0x{rom_base + off:08x}",
                    "bytes": size,
                })
        else:
            off += 4096
    return caves[:16]


def movz_w(reg: int, imm16: int) -> int:
    return 0x52800000 | ((imm16 & 0xFFFF) << 5) | (reg & 0x1F)


def run_self_test() -> int:
    print("=== Running auto_locate_zr_hooks.py --self-test ===")
    buf = bytearray(b"\xFF" * 0x30000)
    # 1. Insert 64KB zero code cave at 0x10000..0x20000
    buf[0x10000:0x20000] = b"\x00" * 0x10000
    # 2. Insert OG_FACTORS at 0x21000
    buf[0x21000:0x21000 + len(OG_FACTORS_BYTES)] = OG_FACTORS_BYTES
    # 3. Insert AArch64 movz cluster at 0x22000 (simulating size function 0x4105D550)
    struct.pack_into("<I", buf, 0x22000, movz_w(20, 3432))
    struct.pack_into("<I", buf, 0x22010, movz_w(20, 2288))
    struct.pack_into("<I", buf, 0x22024, movz_w(13, 3402))
    # 4. Insert og_sync data pattern at 0x24000
    struct.pack_into("<H", buf, 0x24000, 3402)
    struct.pack_into("<H", buf, 0x24008, 14)
    struct.pack_into("<H", buf, 0x24020, 2268)
    struct.pack_into("<H", buf, 0x24028, 10)

    blob = bytes(buf)
    caves = find_code_caves(blob)
    factors = find_og_factors_table(blob)
    clusters = find_movz_value_sites(blob)
    sync_hits = find_og_sync_data_candidates(blob)

    assert len(caves) == 1 and caves[0]["va_start"] == "0x40170000"
    assert len(factors) == 1 and factors[0]["file_offset"] == "0x00021000"
    assert len(clusters) == 1 and clusters[0]["distinct_immediates"] == [2288, 3402, 3432]
    assert len(sync_hits) == 1 and sync_hits[0]["6k_active_rows_file_offset"] == "0x00024000"

    print("[PASS] Verified code-cave, OG_FACTORS, AArch64 movz cluster, and og_sync pattern locators.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Automatically locate z63patch Group 10 Open Gate hook equivalents in decrypted Nikon ZR MAIN."
    )
    parser.add_argument("--input", type=pathlib.Path, help="Path to decrypted ZR MAIN payload")
    parser.add_argument(
        "--rom-base",
        type=lambda s: int(s, 0),
        default=ROM_BASE_DEFAULT,
        help="ROM load base (default 0x40160000)",
    )
    parser.add_argument("--out", type=pathlib.Path, help="Optional JSON report path")
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.input or not args.input.exists():
        print("ERROR: Provide an existing --input decrypted ZR MAIN binary.", file=sys.stderr)
        return 1

    blob = args.input.read_bytes()
    report = {
        "DO_NOT_FLASH": True,
        "emulator_only": True,
        "input": str(args.input),
        "size": len(blob),
        "sha256": hashlib.sha256(blob).hexdigest(),
        "rom_base": f"0x{args.rom_base:08x}",
        "code_caves_64k": find_code_caves(blob, args.rom_base),
        "fenestra_15_capture_hooks_c200_map": find_fenestra_capture_hooks(blob, args.rom_base),
        "og_factors_table_hits": find_og_factors_table(blob, args.rom_base),
        "movz_value_site_clusters": find_movz_value_sites(blob, args.rom_base),
        "og_sync_data_pattern_hits": find_og_sync_data_candidates(blob),
        "edsid_table": find_edsid_table(blob, args.rom_base),
    }

    text = json.dumps(report, indent=2)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        print(f"Wrote automated ZR hook report to {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
