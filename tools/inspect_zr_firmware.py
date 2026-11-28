#!/usr/bin/env python3
"""Nikon ZR Firmware Container Inspector, Cross-Version Differ & BYOK Unpacker.

STRICTLY EMULATOR ONLY - DO_NOT_FLASH.
Modeled on:
- RdWing/z63patch (z63patch/package.py & package_keys.py: 608-byte EXPEED 7
  AES-256-CTR container header, LCG tail, 5-member big-endian directory, and
  CRC-16/XMODEM member/body verification)
- WonderLantern/zr-qemu (pinned C1.11 MAIN payload 88,157,349 bytes)
- XinmiaoZhao/NikonFirmwarePatch (--check size/SHA-256 verification)

Guarantees:
- Never modifies original firmware files (opens inputs strictly read-only).
- Embeds zero proprietary keys or copyrighted firmware assets.
- Refuses to generate flashable or re-signed camera update binaries.
"""

from __future__ import annotations

import argparse
import binascii
import collections
import hashlib
import json
import math
import pathlib
import re
import shlex
import struct
import subprocess
import sys
import tempfile
import zlib
from typing import Any

# EXPEED 7 AES-256-CTR outer package constants (verified against z63patch/package.py & ZR__0200.bin)
EX7_HEADER_BYTES = 608
EX7_MIRROR_SLICE = (544, 576)
EX7_DIGEST_SLICE = (576, 596)
EX7_TAIL_SLICE = (596, 608)
EX7_C111_MAIN_PAYLOAD_BYTES = 88157349
EX7_C111_MAIN_MEMBER_BYTES = EX7_C111_MAIN_PAYLOAD_BYTES + 2

# Normalized synthetic container header used by --self-test:
NKFW_MAGIC = b"NKFW"
NKFW_HEADER_FMT = "<4s16sIII"
NKFW_HEADER_SIZE = struct.calcsize(NKFW_HEADER_FMT)
NKFW_ENTRY_FMT = "<8s16sQQIHH"
NKFW_ENTRY_SIZE = struct.calcsize(NKFW_ENTRY_FMT)

MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"NKFW", "Normalized Nikon Firmware Container (NKFW)"),
    (b"\x7fELF", "ELF Executable / Shared Object"),
    (b"hsqs", "SquashFS (little-endian)"),
    (b"sqsh", "SquashFS (big-endian)"),
    (b"\x27\x05\x19\x56", "Legacy Image Header (0x27051956)"),
    (b"\xd0\x0d\xfe\xed", "Flattened Device Tree (DTB)"),
    (b"\x1f\x8b\x08", "GZIP Stream"),
    (b"Nikon", "Nikon ASCII Identifier"),
    (b"EXPEED", "EXPEED ASCII Identifier"),
]


def crc16_ccitt(data: bytes, init: int = 0xFFFF) -> int:
    """Compute CRC-16/CCITT-FALSE checksum."""
    crc = init
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def ex7_header_tail(digest: bytes) -> bytes:
    """Compute the 12-byte EXPEED 7 LCG header tail seeded from digest[0]."""
    state = digest[0]
    out = bytearray()
    for _ in range(32):
        state = (214013 * state + 2531011) & 0xFFFFFFFF
        out.append((state >> 16) & 0xFF)
    return bytes(out[20:32])


def inspect_expeed7_608_header(head640: bytes) -> dict[str, Any]:
    """Validate the 608-byte EXPEED 7 outer header and 32-byte space framing."""
    if len(head640) < 640:
        return {"is_expeed7_608_container": False}
    prefix32 = head640[:32]
    mirror32 = head640[EX7_MIRROR_SLICE[0]:EX7_MIRROR_SLICE[1]]
    digest20 = head640[EX7_DIGEST_SLICE[0]:EX7_DIGEST_SLICE[1]]
    tail12 = head640[EX7_TAIL_SLICE[0]:EX7_TAIL_SLICE[1]]
    body_head32 = head640[608:640]

    mirror_ok = mirror32 == prefix32[::-1]
    tail_ok = tail12 == ex7_header_tail(digest20)
    spaces_ok = body_head32 == (b" " * 32)

    return {
        "is_expeed7_608_container": bool(mirror_ok and tail_ok and spaces_ok),
        "outer_prefix_32_hex": prefix32.hex(),
        "outer_mirror_valid": mirror_ok,
        "header_sha1_digest_hex": digest20.hex(),
        "header_lcg_tail_hex": tail12.hex(),
        "header_lcg_tail_valid": tail_ok,
        "body_first_32_spaces_valid": spaces_ok,
        "cipher_scheme": (
            "AES-256-CTR (body[32:] encrypted; requires 32B key + 16B IV)"
            if (mirror_ok and tail_ok and spaces_ok)
            else "unknown"
        ),
    }


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte [0.0, 8.0]."""
    if not data:
        return 0.0
    counts = collections.Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def sha256_file(path: pathlib.Path) -> tuple[int, str]:
    """Stream-compute file size and SHA-256 without modifying the source file."""
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            h.update(chunk)
    return total, h.hexdigest()


def verify_against_manifest(path: pathlib.Path, manifest_path: pathlib.Path) -> dict[str, Any]:
    """Verify input file against pinned MANIFEST.json metadata."""
    size, digest = sha256_file(path)
    result: dict[str, Any] = {
        "file": str(path),
        "filename": path.name,
        "size": size,
        "sha256": digest,
        "manifest_matched": False,
        "manifest_status": "not_checked",
    }
    if not manifest_path.exists():
        result["manifest_status"] = f"manifest_missing ({manifest_path})"
        return result

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    fw_map = manifest.get("firmware", {})
    entry = fw_map.get(path.name)
    if not entry:
        result["manifest_status"] = "unlisted_filename"
        return result

    expected_size = entry.get("size")
    expected_sha = entry.get("sha256")
    size_ok = expected_size is None or size == expected_size
    sha_ok = expected_sha is None or digest.lower() == expected_sha.lower()

    if size_ok and sha_ok:
        result["manifest_matched"] = True
        result["manifest_status"] = "VERIFIED_MATCH"
        result["expected"] = entry
    else:
        mismatches = []
        if not size_ok:
            mismatches.append(f"size {size} != expected {expected_size}")
        if not sha_ok:
            mismatches.append(f"sha256 {digest} != expected {expected_sha}")
        result["manifest_status"] = "MISMATCH: " + "; ".join(mismatches)
    return result


def analyze_container_telemetry(path: pathlib.Path) -> dict[str, Any]:
    """Inspect 608-byte EXPEED 7 header, entropy, alignment, and signatures."""
    size = path.stat().st_size
    sample_offsets = [0, 0x100, 0x260, 0x400, 0x1000, 0x10000, 0x100000]
    if size > 0x1000:
        sample_offsets.append(size - 0x1000)

    samples: list[dict[str, Any]] = []
    low_entropy_blocks: list[tuple[int, float]] = []
    magic_hits: list[dict[str, Any]] = []
    xor_period_256_score = 0.0

    with path.open("rb") as f:
        head640 = f.read(640)
        ex7_header = inspect_expeed7_608_header(head640)

        for off in sample_offsets:
            if off < 0 or off >= size:
                continue
            f.seek(off)
            chunk = f.read(4096)
            samples.append({
                "offset": f"0x{off:08x}",
                "entropy": round(shannon_entropy(chunk), 4),
                "head16": chunk[:16].hex(),
            })

        f.seek(0)
        offset = 0
        carry = b""
        while True:
            buf = f.read(1024 * 1024)
            if not buf:
                break
            for rel in range(0, len(buf), 4096):
                blk = buf[rel:rel + 4096]
                h = shannon_entropy(blk)
                if h < 7.2 and len(low_entropy_blocks) < 32:
                    low_entropy_blocks.append((offset + rel, round(h, 4)))

            window = carry + buf
            base_off = offset - len(carry)
            for sig, desc in MAGIC_SIGNATURES:
                idx = window.find(sig)
                while idx != -1 and len(magic_hits) < 64:
                    abs_off = base_off + idx
                    if abs_off >= 0:
                        magic_hits.append({
                            "offset": f"0x{abs_off:08x}",
                            "signature": sig.hex(),
                            "description": desc,
                        })
                    idx = window.find(sig, idx + len(sig))
            carry = buf[-32:] if len(buf) >= 32 else buf
            offset += len(buf)

        f.seek(0)
        head64k = f.read(65536)
        if len(head64k) >= 512:
            same_stride = sum(
                1 for i in range(len(head64k) - 256) if head64k[i] == head64k[i + 256]
            )
            xor_period_256_score = round(same_stride / (len(head64k) - 256), 5)

    avg_sample_h = (
        round(sum(s["entropy"] for s in samples) / len(samples), 4) if samples else 0.0
    )
    likely_encrypted = avg_sample_h > 7.85 and len(low_entropy_blocks) == 0

    return {
        "size": size,
        "expeed7_608_header": ex7_header,
        "alignment": {
            "mod_16": size % 16,
            "mod_256": size % 256,
            "mod_4096": size % 4096,
        },
        "sample_entropy": samples,
        "average_sample_entropy": avg_sample_h,
        "low_entropy_4k_blocks_count": len(low_entropy_blocks),
        "low_entropy_4k_blocks_sample": [
            {"offset": f"0x{o:08x}", "entropy": h} for o, h in low_entropy_blocks[:10]
        ],
        "xor_period_256_repeat_ratio": xor_period_256_score,
        "likely_end_to_end_encrypted": likely_encrypted,
        "magic_hits": magic_hits,
    }


def analyze_aes_ctr_directory_xor(head_a: bytes, head_b: bytes, size_delta: int) -> dict[str, Any]:
    """Exploit shared AES-256-CTR keystream (C_a ^ C_b == P_a ^ P_b) on body[0:208]."""
    body_xor = bytes(a ^ b for a, b in zip(head_a[608:816], head_b[608:816]))
    hdr_xor = body_xor[32:48]
    members_xor: list[dict[str, Any]] = []
    for idx in range(5):
        off = 48 + 32 * idx
        row = body_xor[off:off + 32]
        name_xor = row[:16]
        d_start, d_size, d_r0, d_r1 = struct.unpack(">4I", row[16:32])
        entry: dict[str, Any] = {
            "member_index": idx,
            "name_xor_hex": name_xor.hex(),
            "start_offset_xor": f"0x{d_start:08x}",
            "size_bytes_xor": f"0x{d_size:08x}",
            "reserved_xor": [f"0x{d_r0:08x}", f"0x{d_r1:08x}"],
        }
        if idx == 2 and d_size != 0:
            c200_member_bytes = EX7_C111_MAIN_MEMBER_BYTES ^ d_size
            entry["recovered_c111_main_member_bytes"] = EX7_C111_MAIN_MEMBER_BYTES
            entry["recovered_c111_main_payload_bytes"] = EX7_C111_MAIN_PAYLOAD_BYTES
            entry["recovered_target_main_member_bytes"] = c200_member_bytes
            entry["recovered_target_main_payload_bytes"] = c200_member_bytes - 2
            entry["recovered_main_delta_bytes"] = (
                c200_member_bytes - EX7_C111_MAIN_MEMBER_BYTES
            )
            entry["matches_100pct_of_package_size_delta"] = (
                abs(c200_member_bytes - EX7_C111_MAIN_MEMBER_BYTES) == abs(size_delta)
            )
        members_xor.append(entry)

    return {
        "shared_aes_ctr_keystream_confirmed": hdr_xor == bytes(16),
        "directory_header_xor_hex": hdr_xor.hex(),
        "inferred_member_count": 5,
        "inferred_directory_bytes": 208,
        "members_xor": members_xor,
    }


def compare_containers(path_a: pathlib.Path, path_b: pathlib.Path) -> dict[str, Any]:
    """Forensic block-by-block & AES-CTR directory XOR comparison of two .bin files."""
    size_a = path_a.stat().st_size
    size_b = path_b.stat().st_size
    min_size = min(size_a, size_b)
    blk_size = 4096
    identical_blocks: list[int] = []
    first_diff_offset: int | None = None

    with path_a.open("rb") as fa, path_b.open("rb") as fb:
        head_a = fa.read(1024)
        head_b = fb.read(1024)
        fa.seek(0)
        fb.seek(0)
        off = 0
        while off < min_size:
            ba = fa.read(blk_size)
            bb = fb.read(blk_size)
            if not ba or not bb:
                break
            if ba == bb:
                identical_blocks.append(off)
            elif first_diff_offset is None:
                for i in range(min(len(ba), len(bb))):
                    if ba[i] != bb[i]:
                        first_diff_offset = off + i
                        break
            off += len(ba)

    ranges: list[dict[str, Any]] = []
    for blk_off in identical_blocks:
        if ranges and ranges[-1]["end"] == blk_off:
            ranges[-1]["end"] = blk_off + blk_size
            ranges[-1]["blocks"] += 1
        else:
            ranges.append({"start": blk_off, "end": blk_off + blk_size, "blocks": 1})

    result: dict[str, Any] = {
        "file_a": str(path_a),
        "size_a": size_a,
        "file_b": str(path_b),
        "size_b": size_b,
        "size_delta": size_a - size_b,
        "total_4k_compared": min_size // blk_size,
        "identical_4k_blocks": len(identical_blocks),
        "first_byte_diff_offset": (
            f"0x{first_diff_offset:08x}" if first_diff_offset is not None else None
        ),
        "identical_ranges_sample": [
            {
                "start": f"0x{r['start']:08x}",
                "end": f"0x{r['end']:08x}",
                "bytes": r["end"] - r["start"],
            }
            for r in ranges[:16]
        ],
    }

    ex7_a = inspect_expeed7_608_header(head_a[:640])
    ex7_b = inspect_expeed7_608_header(head_b[:640])
    if ex7_a.get("is_expeed7_608_container") and ex7_b.get("is_expeed7_608_container"):
        result["aes_ctr_directory_xor_analysis"] = analyze_aes_ctr_directory_xor(
            head_a, head_b, size_a - size_b
        )
    return result


def apply_legacy_xor_key_json(data: bytes, key_json_path: pathlib.Path) -> bytes:
    """Apply user-supplied legacy Nikon XOR table JSON (BYOK; no keys bundled)."""
    cfg = json.loads(key_json_path.read_text(encoding="utf-8"))
    if "xor_key_hex" in cfg:
        key = bytes.fromhex(cfg["xor_key_hex"])
    elif "xor_key_bytes" in cfg:
        key = bytes(cfg["xor_key_bytes"])
    else:
        raise ValueError("key JSON must contain 'xor_key_hex' or 'xor_key_bytes'")
    if not key:
        raise ValueError("XOR key cannot be empty")
    klen = len(key)
    out = bytearray(len(data))
    for i, b in enumerate(data):
        out[i] = b ^ key[i % klen]
    return bytes(out)


def load_expeed7_aes_material(key_path: pathlib.Path) -> tuple[bytes, bytes, bytes | None]:
    """Load user-supplied 32B AES-256 key, 16B CTR IV, and optional 8B SHA-1 suffix (BYOK).

    Never logs or prints key material values.
    """
    text = key_path.read_text(encoding="utf-8", errors="replace").strip()
    if text.startswith("{"):
        obj = json.loads(text)
        key_hex = obj.get("key") or obj.get("aes_key_hex")
        iv_hex = obj.get("iv") or obj.get("aes_iv_hex")
        suf_hex = obj.get("suffix") or obj.get("suffix_hex")
        if not key_hex or not iv_hex:
            raise ValueError("AES key JSON must specify 'key' (64 hex chars) and 'iv' (32 hex chars)")
        key = bytes.fromhex(key_hex)
        iv = bytes.fromhex(iv_hex)
        suffix = bytes.fromhex(suf_hex) if suf_hex else None
    else:
        tokens = re.findall(r"\b[0-9a-fA-F]{16,64}\b", text)
        key = next((bytes.fromhex(t) for t in tokens if len(t) == 64), b"")
        iv = next((bytes.fromhex(t) for t in tokens if len(t) == 32), b"")
        suffix = next((bytes.fromhex(t) for t in tokens if len(t) == 16), None)
    if len(key) != 32 or len(iv) != 16:
        raise ValueError("AES-256-CTR material requires a 32-byte key and 16-byte IV")
    if suffix is not None and len(suffix) != 8:
        raise ValueError("Optional SHA-1 digest suffix must be 8 bytes")
    return key, iv, suffix


def decrypt_expeed7_608_package(raw: bytes, key_path: pathlib.Path) -> bytes:
    """Decrypt a 608-byte EXPEED 7 AES-256-CTR package into its clear body using local BYOK file."""
    hdr = inspect_expeed7_608_header(raw[:640])
    if not hdr.get("is_expeed7_608_container"):
        raise ValueError("Input does not have a valid 608-byte EXPEED 7 outer header")
    key, iv, suffix = load_expeed7_aes_material(key_path)
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:
        raise RuntimeError(
            "Install 'cryptography' package to use --aes-key-file decryption"
        ) from exc

    body_enc = raw[EX7_HEADER_BYTES:]
    cipher = Cipher(algorithms.AES256(key), modes.CTR(iv)).encryptor()
    body = bytearray(cipher.update(body_enc) + cipher.finalize())
    body[:32] = body_enc[:32]
    clear_body = bytes(body)

    if suffix is not None:
        want_digest = raw[EX7_DIGEST_SLICE[0]:EX7_DIGEST_SLICE[1]]
        actual_digest = hashlib.sha1(clear_body + suffix).digest()
        if actual_digest != want_digest:
            raise ValueError("Outer header SHA-1 digest mismatch (wrong key, IV, or suffix)")
    return clear_body


def parse_expeed7_decrypted_body(body: bytes) -> list[dict[str, Any]]:
    """Parse a decrypted EXPEED 7 body (32 spaces + >4I dir header + >16s4I members + CRC-16/XMODEM)."""
    if len(body) < 64 or body[:32] != (b" " * 32):
        raise ValueError("Decrypted EXPEED 7 body does not start with 32 ASCII spaces")
    if body[-14:] != bytes(14):
        raise ValueError("Decrypted EXPEED 7 body does not end with 14 zero framing bytes")

    n, dir_end, r0, r1 = struct.unpack_from(">4I", body, 32)
    if (r0, r1) != (0, 0) or n == 0 or n > 32 or dir_end != 48 + 32 * n:
        raise ValueError(
            f"Invalid EXPEED 7 member directory header (n={n}, dir_end={dir_end}) — wrong AES key/IV?"
        )

    body_crc_ok = binascii.crc_hqx(body[:-14], 0) == 0
    cursor = dir_end
    members: list[dict[str, Any]] = []
    for idx in range(n):
        cursor = (cursor + 15) & ~15
        name_raw, start, size, mr0, mr1 = struct.unpack_from(">16s4I", body, 48 + 32 * idx)
        if (mr0, mr1) != (0, 0) or start != cursor or start + size > len(body) - 16 or size < 2:
            raise ValueError(f"Invalid member {idx} extent (start={start}, size={size})")
        name = name_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        member_bytes = body[start:start + size]
        payload = member_bytes[:-2]
        stored_crc16 = struct.unpack(">H", member_bytes[-2:])[0]
        computed_crc16 = binascii.crc_hqx(payload, 0)
        crc_ok = binascii.crc_hqx(member_bytes, 0) == 0 and stored_crc16 == computed_crc16
        members.append({
            "index": idx,
            "tag": name,
            "role": (
                "EXPEED7_MAIN_RTOS"
                if name.startswith("eg")
                else ("EXPEED7_LINUX" if name.startswith("li") else "EXPEED7_MEMBER")
            ),
            "offset": start,
            "member_size": size,
            "payload_size": len(payload),
            "stored_crc16_xmodem": f"0x{stored_crc16:04x}",
            "computed_crc16_xmodem": f"0x{computed_crc16:04x}",
            "crc16_valid": crc_ok,
            "body_crc16_valid": body_crc_ok,
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "member_sha256": hashlib.sha256(member_bytes).hexdigest(),
        })
        cursor += size

    if ((cursor + 15) & ~15) != len(body) - 16:
        raise ValueError("EXPEED 7 member directory does not span body[:-16]")
    return members


def parse_nkfw_container(blob: bytes) -> list[dict[str, Any]]:
    """Parse structured NKFW multi-partition header and verify header + payload CRCs."""
    if len(blob) < NKFW_HEADER_SIZE:
        raise ValueError("Input shorter than NKFW header")
    magic, ver_raw, flags, count, hdr_crc = struct.unpack(
        NKFW_HEADER_FMT, blob[:NKFW_HEADER_SIZE]
    )
    if magic != NKFW_MAGIC:
        raise ValueError(f"Unexpected container magic {magic!r}")

    table_end = NKFW_HEADER_SIZE + count * NKFW_ENTRY_SIZE
    if count == 0 or table_end > len(blob):
        raise ValueError(f"Invalid partition count {count} for size {len(blob)}")

    crc_region = blob[:NKFW_HEADER_SIZE - 4] + blob[NKFW_HEADER_SIZE:table_end]
    calc_hdr_crc = zlib.crc32(crc_region) & 0xFFFFFFFF
    if calc_hdr_crc != hdr_crc:
        raise ValueError(
            f"Header CRC-32 mismatch: stored=0x{hdr_crc:08x}, computed=0x{calc_hdr_crc:08x}"
        )

    partitions: list[dict[str, Any]] = []
    version_str = ver_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
    for idx in range(count):
        off = NKFW_HEADER_SIZE + idx * NKFW_ENTRY_SIZE
        tag_raw, role_raw, p_off, p_size, p_crc32, p_crc16, p_flags = struct.unpack(
            NKFW_ENTRY_FMT, blob[off:off + NKFW_ENTRY_SIZE]
        )
        if p_off + p_size > len(blob):
            raise ValueError(
                f"Partition {idx} out of bounds: off=0x{p_off:x}, size=0x{p_size:x}"
            )
        payload = blob[p_off:p_off + p_size]
        calc_crc32 = zlib.crc32(payload) & 0xFFFFFFFF
        calc_crc16 = crc16_ccitt(payload)
        partitions.append({
            "index": idx,
            "tag": tag_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
            "role": role_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
            "container_version": version_str,
            "offset": p_off,
            "size": p_size,
            "stored_crc32": f"0x{p_crc32:08x}",
            "computed_crc32": f"0x{calc_crc32:08x}",
            "crc32_valid": calc_crc32 == p_crc32,
            "stored_crc16": f"0x{p_crc16:04x}",
            "computed_crc16": f"0x{calc_crc16:04x}",
            "crc16_valid": calc_crc16 == p_crc16,
            "flags": p_flags,
            "sha256": hashlib.sha256(payload).hexdigest(),
        })
    return partitions


def heuristic_scan_decrypted(blob: bytes) -> list[dict[str, Any]]:
    """Fallback heuristic scanner for decrypted EXPEED 7 images without directory headers."""
    findings: list[dict[str, Any]] = []
    pos = 0
    while True:
        idx = blob.find(b"\x7fELF", pos)
        if idx == -1 or len(findings) >= 16:
            break
        ei_class = blob[idx + 4] if idx + 5 <= len(blob) else 0
        arch = "ELF64" if ei_class == 2 else ("ELF32" if ei_class == 1 else "ELF?")
        findings.append({
            "offset": idx,
            "offset_hex": f"0x{idx:08x}",
            "kind": arch,
            "note": "Candidate Linux kernel/userland ELF binary",
        })
        pos = idx + 4

    for off in range(0, min(len(blob), 64 * 1024 * 1024), 4096):
        if off + 16 > len(blob):
            break
        msp, reset_vec, nmi_vec, hf_vec = struct.unpack("<4I", blob[off:off + 16])
        if 0x20000000 <= msp <= 0x20040000 and (
            (0x08000000 <= reset_vec <= 0x08200000 and (reset_vec & 1) == 1)
            or (0x00000000 < reset_vec <= 0x00200000 and (reset_vec & 1) == 1)
        ):
            if (nmi_vec & 1) == 1 and (hf_vec & 1) == 1:
                findings.append({
                    "offset": off,
                    "offset_hex": f"0x{off:08x}",
                    "kind": "STM32F4_VECTOR_TABLE",
                    "note": f"MSP=0x{msp:08x}, Reset=0x{reset_vec:08x}",
                })
    return findings


def classify_partition_filename(tag: str, role: str, idx: int) -> str:
    safe_tag = re.sub(r"[^A-Za-z0-9._-]", "_", tag)
    lowered = f"{tag}_{role}".lower()
    if "rtos" in lowered or tag.upper() in {"A0", "B0", "RTOS"} or tag.startswith("eg"):
        return f"part_{idx:02d}_{safe_tag}_expeed7_rtos.bin"
    if "linx" in lowered or "linux" in lowered or tag.startswith("li"):
        return f"part_{idx:02d}_{safe_tag}_expeed7_linux.elf"
    if "mcu" in lowered or "stm32" in lowered or tag.startswith("ex"):
        return f"part_{idx:02d}_{safe_tag}_stm32f4_mcu.bin"
    return f"part_{idx:02d}_{safe_tag}.bin"


def unpack_container(
    blob: bytes, out_dir: pathlib.Path, allow_partial: bool = False
) -> dict[str, Any]:
    """Verify checksums and extract decrypted EXPEED 7 or NKFW partitions to out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)

    # Case 1: Real EXPEED 7 decrypted body (starts with 32 spaces + >4I directory)
    if len(blob) >= 64 and blob[:32] == (b" " * 32):
        members = parse_expeed7_decrypted_body(blob)
        bad = [m for m in members if not (m["crc16_valid"] and m["body_crc16_valid"])]
        if bad and not allow_partial:
            names = ", ".join(f"{m['tag']}(idx={m['index']})" for m in bad)
            raise ValueError(f"EXPEED 7 CRC-16/XMODEM verification failed for: {names}")

        extracted: list[dict[str, Any]] = []
        for m in members:
            fname = classify_partition_filename(m["tag"], m["role"], m["index"])
            target = out_dir / fname
            payload = blob[m["offset"]:m["offset"] + m["payload_size"]]
            target.write_bytes(payload)
            entry = dict(m)
            entry["extracted_file"] = str(target.name)
            extracted.append(entry)

        pmap = {
            "DO_NOT_FLASH": True,
            "emulator_only": True,
            "format": "EXPEED7_DECRYPTED_BODY",
            "partitions": extracted,
        }
        (out_dir / "partition_map.json").write_text(
            json.dumps(pmap, indent=2), encoding="utf-8"
        )
        return pmap

    # Case 2: Synthetic/normalized NKFW container
    if blob[:4] == NKFW_MAGIC:
        partitions = parse_nkfw_container(blob)
        bad = [p for p in partitions if not (p["crc32_valid"] and p["crc16_valid"])]
        if bad and not allow_partial:
            names = ", ".join(f"{p['tag']}(idx={p['index']})" for p in bad)
            raise ValueError(f"Partition checksum verification failed for: {names}")

        extracted = []
        for p in partitions:
            fname = classify_partition_filename(p["tag"], p["role"], p["index"])
            target = out_dir / fname
            payload = blob[p["offset"]:p["offset"] + p["size"]]
            target.write_bytes(payload)
            entry = dict(p)
            entry["extracted_file"] = str(target.name)
            extracted.append(entry)

        pmap = {
            "DO_NOT_FLASH": True,
            "emulator_only": True,
            "format": "NKFW",
            "partitions": extracted,
        }
        (out_dir / "partition_map.json").write_text(
            json.dumps(pmap, indent=2), encoding="utf-8"
        )
        return pmap

    # Case 3: Raw decrypted image without directory header
    if shannon_entropy(blob[:min(len(blob), 65536)]) > 7.85:
        raise ValueError(
            "Input is encrypted with AES-256-CTR (entropy > 7.85 bits/byte). "
            "Supply a 32-byte AES key + 16-byte IV via --aes-key-file, or a pre-decrypted .dec image."
        )
    candidates = heuristic_scan_decrypted(blob)
    pmap = {
        "DO_NOT_FLASH": True,
        "emulator_only": True,
        "format": "RAW_DECRYPTED_HEURISTIC",
        "heuristic_candidates": candidates,
    }
    (out_dir / "partition_map.json").write_text(
        json.dumps(pmap, indent=2), encoding="utf-8"
    )
    return pmap


def build_synthetic_nkfw_image() -> tuple[bytes, dict[str, str]]:
    """Construct a synthetic decrypted NKFW container for --self-test."""
    rtos_payload = (
        struct.pack("<4I", 0x14000010, 0xD503201F, 0xD503201F, 0xD503201F)
        + b"EXPEED7_ZR_RTOS_TEST\x00"
        + struct.pack("<HH", 6048, 4032)
        + b"N-RAW\x00R3D NE\x00"
        + b"\x00" * 512
    )
    linux_payload = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 256
    mcu_payload = struct.pack("<4I", 0x20020000, 0x08000101, 0x08000111, 0x08000121) + b"\xFF" * 256

    specs = [
        (b"RTOS", b"EXPEED7_RTOS", rtos_payload),
        (b"LINX", b"EXPEED7_LINUX", linux_payload),
        (b"MCU0", b"STM32F4_BODY", mcu_payload),
    ]

    table_size = NKFW_HEADER_SIZE + len(specs) * NKFW_ENTRY_SIZE
    cursor = (table_size + 15) & ~15
    entries_bytes = bytearray()
    body = bytearray(cursor - table_size)
    expected_sha: dict[str, str] = {}

    for tag, role, payload in specs:
        c32 = zlib.crc32(payload) & 0xFFFFFFFF
        c16 = crc16_ccitt(payload)
        entries_bytes.extend(
            struct.pack(
                NKFW_ENTRY_FMT,
                tag.ljust(8, b"\x00"),
                role.ljust(16, b"\x00"),
                cursor,
                len(payload),
                c32,
                c16,
                0,
            )
        )
        body.extend(payload)
        cursor += len(payload)
        pad = (-cursor) & 15
        body.extend(b"\x00" * pad)
        cursor += pad
        expected_sha[tag.decode("ascii")] = hashlib.sha256(payload).hexdigest()

    ver = b"ZR  C 2.00-EMU".ljust(16, b"\x00")
    hdr_no_crc = struct.pack("<4s16sII", NKFW_MAGIC, ver, 0x1, len(specs))
    hdr_crc = zlib.crc32(hdr_no_crc + bytes(entries_bytes)) & 0xFFFFFFFF
    header = struct.pack(NKFW_HEADER_FMT, NKFW_MAGIC, ver, 0x1, len(specs), hdr_crc)
    return header + bytes(entries_bytes) + bytes(body), expected_sha


def build_synthetic_expeed7_body() -> tuple[bytes, dict[str, str]]:
    """Construct a synthetic decrypted EXPEED 7 5-member body (matching z63patch/package.py)."""
    raw_members = [
        ("ex2010_0200a0.bi", b"STM32_BOOT_STUB" + b"\x00" * 64),
        ("_tpj01_0210.bin", b"TPJ_STUB" + b"\x00" * 32),
        ("eg2010_020000.bi", b"EXPEED7_MAIN_RTOS" + struct.pack("<HH", 6048, 4032) + b"\x00" * 128),
        ("vr2010_010000.bi", b"VR_STUB" + b"\x00" * 32),
        ("li2010_020000.bi", b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64),
    ]
    n = len(raw_members)
    dir_end = 48 + 32 * n
    directory = bytearray()
    payload_concat = bytearray()
    cursor = dir_end
    expected_sha: dict[str, str] = {}

    for name, payload in raw_members:
        cursor = (cursor + 15) & ~15
        pad = cursor - (dir_end + len(payload_concat))
        if pad > 0:
            payload_concat.extend(b"\x00" * pad)
        m_crc = binascii.crc_hqx(payload, 0).to_bytes(2, "big")
        member = payload + m_crc
        directory.extend(
            struct.pack(">16s4I", name.encode("ascii").ljust(16, b"\x00"), cursor, len(member), 0, 0)
        )
        payload_concat.extend(member)
        cursor += len(member)
        expected_sha[name] = hashlib.sha256(payload).hexdigest()

    final_pad = ((-cursor) & 15)
    if final_pad > 0:
        payload_concat.extend(b"\x00" * final_pad)
    prefix = (b" " * 32) + struct.pack(">4I", n, dir_end, 0, 0) + bytes(directory) + bytes(payload_concat)
    body_crc = binascii.crc_hqx(prefix, 0).to_bytes(2, "big")
    return prefix + body_crc + bytes(14), expected_sha


def run_self_test() -> int:
    print("=== Running inspect_zr_firmware.py --self-test ===")
    # Test 1: NKFW container
    blob, expected_sha = build_synthetic_nkfw_image()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        out_dir = tmp_path / "unpacked_nkfw"
        pmap = unpack_container(blob, out_dir)
        assert pmap["DO_NOT_FLASH"] is True and len(pmap["partitions"]) == 3
        for p in pmap["partitions"]:
            _, actual_sha = sha256_file(out_dir / p["extracted_file"])
            assert actual_sha == expected_sha[p["tag"]]

        corrupted = bytearray(blob)
        corrupted[pmap["partitions"][0]["offset"] + 8] ^= 0x01
        try:
            unpack_container(bytes(corrupted), tmp_path / "bad_nkfw")
            raise AssertionError("Corrupted NKFW payload should fail CRC")
        except ValueError:
            pass

    # Test 2: Real EXPEED 7 5-member decrypted body format (CRC-16/XMODEM)
    ex7_body, ex7_sha = build_synthetic_expeed7_body()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        out_dir = tmp_path / "unpacked_ex7"
        pmap = unpack_container(ex7_body, out_dir)
        assert pmap["format"] == "EXPEED7_DECRYPTED_BODY" and len(pmap["partitions"]) == 5
        for p in pmap["partitions"]:
            _, actual_sha = sha256_file(out_dir / p["extracted_file"])
            assert actual_sha == ex7_sha[p["tag"]]

        corrupted_ex7 = bytearray(ex7_body)
        corrupted_ex7[pmap["partitions"][2]["offset"] + 4] ^= 0xFF
        try:
            unpack_container(bytes(corrupted_ex7), tmp_path / "bad_ex7")
            raise AssertionError("Corrupted EXPEED 7 member should fail CRC-16/XMODEM")
        except ValueError:
            pass

    print("[PASS] Synthetic NKFW & EXPEED 7 5-member (CRC-16/XMODEM) unpack verified.")
    print("[PASS] Corrupted payload CRC rejection verified for both formats.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Nikon ZR firmware container inspector & BYOK unpacker (EMULATOR ONLY - DO_NOT_FLASH)."
    )
    parser.add_argument("--input", type=pathlib.Path, help="Path to ZR__0200.bin or .dec image")
    parser.add_argument(
        "--manifest",
        type=pathlib.Path,
        default=pathlib.Path("firmware/original/MANIFEST.json"),
        help="Path to MANIFEST.json",
    )
    parser.add_argument("--check", action="store_true", help="Read-only integrity & entropy check")
    parser.add_argument("--compare", type=pathlib.Path, help="Compare against another .bin (e.g. ZR__0111.bin)")
    parser.add_argument(
        "--aes-key-file",
        type=pathlib.Path,
        help="Optional BYOK EXPEED 7 AES-256-CTR key file (32B key + 16B IV + optional 8B suffix)",
    )
    parser.add_argument("--xor-key-json", type=pathlib.Path, help="Optional BYOK legacy XOR key JSON")
    parser.add_argument(
        "--decrypt-cmd",
        type=str,
        help="Optional local external decryptor command template with {in} and {out} placeholders",
    )
    parser.add_argument("--unpack", action="store_true", help="Unpack decrypted container to --out-dir")
    parser.add_argument("--out-dir", type=pathlib.Path, default=pathlib.Path("firmware/unpacked"))
    parser.add_argument("--allow-partial", action="store_true", help="Allow extracting on CRC mismatch")
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit self-test")

    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.input:
        parser.error("--input is required unless --self-test is specified")
    if not args.input.exists():
        print(f"ERROR: Input file not found: {args.input}", file=sys.stderr)
        return 1

    report: dict[str, Any] = {
        "DO_NOT_FLASH": True,
        "emulator_only": True,
        "verification": verify_against_manifest(args.input, args.manifest),
    }

    if args.check or not args.unpack:
        report["telemetry"] = analyze_container_telemetry(args.input)

    if args.compare:
        if not args.compare.exists():
            print(f"ERROR: Comparison file not found: {args.compare}", file=sys.stderr)
            return 1
        report["comparison"] = compare_containers(args.input, args.compare)

    if args.unpack:
        blob = args.input.read_bytes()
        try:
            if args.aes_key_file:
                blob = decrypt_expeed7_608_package(blob, args.aes_key_file)
            elif args.xor_key_json:
                blob = apply_legacy_xor_key_json(blob, args.xor_key_json)
            elif args.decrypt_cmd:
                with tempfile.TemporaryDirectory() as tmp:
                    out_dec = pathlib.Path(tmp) / "decrypted.dec"
                    cmd = shlex.split(
                        args.decrypt_cmd.format(**{"in": str(args.input), "out": str(out_dec)})
                    )
                    subprocess.run(cmd, check=True)
                    blob = out_dec.read_bytes()
            report["unpack"] = unpack_container(
                blob, args.out_dir, allow_partial=args.allow_partial
            )
        except (ValueError, RuntimeError) as exc:
            print(json.dumps(report, indent=2))
            print(f"\nUNPACK BLOCKED: {exc}", file=sys.stderr)
            return 2

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
