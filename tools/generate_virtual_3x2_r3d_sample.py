#!/usr/bin/env python3
"""Generate a virtual Nikon ZR 6K 3:2 Open Gate (6048 x 4032 active / 6060 x 4040 coded)
R3D NE (.R3D) test sample from a stock Nikon ZR 16:9 recording (`ZR_Skin_Tone_Couple.mov`).

STRICTLY EMULATOR ONLY - DO_NOT_FLASH.

Synthetic NLE/decoder proof (tested against REDline / REDR3D-x64.dll R3DSDK 9.1.1):
1. Keeps full untouched 16-precinct IntoPIX JPEG XS / TICO-RAW `0xFF20` slices
   for slices 0..62 (only renumbering the 16-bit slice index `0x0000..0x003E`) so no
   internal precinct lengths (`Lprc`) or entropy streams are ever truncated.
2. Builds slice 63 (the final 8-row slice: 4040 = 63 * 64 + 8) with **2 precincts**
   (`ceil(8 / 4) = 2`) extracted cleanly from stock slice 53 (which carries 5 precincts
   for 18 trailing rows), followed immediately by `0xFF11` (EOC).
3. Patches every container/frame structure consistently:
   - QuickTime `mdat` 32-bit atom size at `0x80000` (with zeroed bytes `0x80008..0x80010`)
   - `tkhd`, `stsd` (`NR3D`), `stsz`, `co64`, `stts`, `mvhd`, `mdhd`, `elst`
   - `NCTG` Tags `0x0013`, `0x0023` (4032), `0x0101` (`1920x1280`), `0x0200001b` (`[11, 6064, 4040, 6064, 4040, 0, 0]`)
   - Per-frame `NRAW`, `NRMT 01100101` (`4040`), `NRMT` IFD `0x0045` (`[6, 4, 6048, 4032]`),
     `0x0058`, `NRTI0100`, and `0xFF12` (`lcod`, `6060x4040`).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import struct
import sys
from typing import Any

LAB_ROOT = pathlib.Path(__file__).resolve().parent.parent
UNPACKED_DIR = LAB_ROOT / "firmware" / "unpacked"
WIN_SRC = pathlib.Path(r"C:\Users\HELIOS NEO 16\Downloads\ZR_Skin_Tone_Couple.R3D\ZR_Skin_Tone_Couple.mov")
WSL_SRC = pathlib.Path("/mnt/c/Users/HELIOS NEO 16/Downloads/ZR_Skin_Tone_Couple.R3D/ZR_Skin_Tone_Couple.mov")

STOCK_SAMPLE_BYTES = 7750656       # 0x764400 = 0x400 header + 0x764000 codestream
STOCK_CODESTREAM_BYTES = 7749632   # 0x764000


def resolve_source_r3d() -> pathlib.Path | None:
    if WIN_SRC.exists():
        return WIN_SRC
    if WSL_SRC.exists():
        return WSL_SRC
    return None


def _parse_precincts(slice_bytes: bytes) -> list[tuple[int, int]]:
    """Return list of (start_offset, end_offset) for JPEG XS / TICO-RAW precincts in a slice."""
    spans: list[tuple[int, int]] = []
    pos = 6
    while pos + 12 <= len(slice_bytes):
        lprc = int.from_bytes(slice_bytes[pos : pos + 3], "big")
        if lprc == 0 or pos + 12 + lprc > len(slice_bytes):
            break
        end = pos + 12 + lprc
        spans.append((pos, end))
        pos = end
        # Stock slices may carry trailing zero padding at end of slice before next 0xFF20 or 0xFF11.
        while pos + 2 <= len(slice_bytes) and slice_bytes[pos : pos + 2] == b"\x00\x00":
            if int.from_bytes(slice_bytes[pos : pos + 3], "big") == 0:
                pos += 1
            else:
                break
    return spans


def transform_frame_to_3x2_opengate(stock_sample: bytes) -> tuple[bytes, int]:
    """Transform one stock 16:9 NRAW/R3D NE frame into a 64-slice 3:2 Open Gate frame.

    Returns (transformed_frame_bytes, exact_codestream_lcod_bytes).
    """
    hdr = bytearray(stock_sample[:0x400])
    cs = stock_sample[0x400:]

    if hdr[4:8] != b"NRAW":
        raise ValueError("Missing NRAW frame atom header")
    if cs[:4] != b"\xff\x10\xff\x50":
        raise ValueError("Missing IntoPIX TICO-RAW SOC/CAP header (0xFF10 0xFF50)")

    # Locate 0xFF12 picture header and first 0xFF20 slice marker
    pos = 2
    ff12_off = -1
    first_slice_off = -1
    while pos + 4 <= min(len(cs), 0x100):
        m = struct.unpack_from(">H", cs, pos)[0]
        mlen = struct.unpack_from(">H", cs, pos + 2)[0]
        if m == 0xFF12:
            ff12_off = pos
        elif m == 0xFF20:
            first_slice_off = pos
            break
        pos += 2 + mlen
    if ff12_off == -1 or first_slice_off == -1:
        raise ValueError("Could not locate 0xFF12 / first 0xFF20 in codestream")

    stock_lcod = struct.unpack_from(">I", cs, ff12_off + 4)[0]
    stock_w, stock_h = struct.unpack_from(">HH", cs, ff12_off + 12)
    if (stock_w, stock_h) != (6060, 3410):
        raise ValueError(f"Expected 6060x3410 stock codestream, got {stock_w}x{stock_h}")

    # Locate all 54 slices (each starting with 0xFF20 0x0004)
    slice_offs: list[int] = []
    spos = first_slice_off
    while True:
        idx = cs.find(b"\xff\x20\x00\x04", spos)
        if idx == -1:
            break
        slice_offs.append(idx)
        spos = idx + 4
    if len(slice_offs) != 54:
        raise ValueError(f"Expected 54 slices, found {len(slice_offs)}")

    stock_slices = [
        cs[slice_offs[i] : (slice_offs[i + 1] if i + 1 < len(slice_offs) else len(cs))]
        for i in range(54)
    ]

    # Stock height 3410 = 53 * 64 + 18 rows -> tail slice 53 has ceil(18 / 4) = 5 precincts.
    # 3:2 Open Gate height 4040 = 63 * 64 + 8 rows -> tail slice 63 needs ceil(8 / 4) = 2 precincts.
    tail_precincts = _parse_precincts(stock_slices[53])
    if len(tail_precincts) < 2:
        raise ValueError(f"Stock tail slice has fewer than 2 precincts: {len(tail_precincts)}")
    tail_end = tail_precincts[1][1]
    tail_2prc = bytearray(stock_slices[53][:tail_end]) + b"\xff\x11"

    raw_64_slices = (
        stock_slices[0:5]       # 5 top slices (+320 rows)
        + stock_slices[0:53]    # 53 original full 64-row slices
        + stock_slices[48:53]   # 5 bottom slices (+320 rows)
        + [bytes(tail_2prc)]    # 1 final 2-precinct (8-row) tail slice + 0xFF11 EOC
    )
    if len(raw_64_slices) != 64:
        raise ValueError(f"Expected 64 output slices, got {len(raw_64_slices)}")

    cs_prefix = bytearray(cs[:first_slice_off])
    out_cs = bytearray(cs_prefix)
    for new_idx, sl in enumerate(raw_64_slices):
        sb = bytearray(sl)
        # Preserve every precinct header/length verbatim; update only the 0xFF20 slice ID (0..63).
        struct.pack_into(">H", sb, 4, new_idx)
        out_cs.extend(sb)

    lcod = len(out_cs)
    pad_after_eoc = (0x400 - (lcod % 0x400)) % 0x400
    out_cs.extend(b"\x00" * pad_after_eoc)
    og_sample_bytes = 0x400 + len(out_cs)

    # Patch 0xFF12 picture header: exact lcod up to 0xFF11 + 6060x4040
    struct.pack_into(">I", out_cs, ff12_off + 4, lcod)
    struct.pack_into(">HH", out_cs, ff12_off + 12, 6060, 4040)

    # Patch NRAW / NRMT / NRTI headers
    struct.pack_into(">I", hdr, 0, og_sample_bytes)

    nrmt_h = hdr.find(b"NRMT\x01\x10\x01\x01\x00")
    assert nrmt_h != -1
    assert struct.unpack_from(">I", hdr, nrmt_h + 9)[0] == 3410
    struct.pack_into(">I", hdr, nrmt_h + 9, 4040)

    ifd45 = hdr.find(b"\x45\x00\x03\x00\x04\x00\x00\x00")
    assert ifd45 != -1
    assert list(struct.unpack_from("<4H", hdr, ifd45 + 8)) == [6, 4, 6048, 3402]
    struct.pack_into("<4H", hdr, ifd45 + 8, 6, 4, 6048, 4032)

    ifd58 = hdr.find(b"0100" + struct.pack("<I", stock_lcod))
    assert ifd58 != -1
    struct.pack_into("<I", hdr, ifd58 + 4, lcod)

    nrti = hdr.find(b"NRTI0100")
    assert nrti != -1
    assert struct.unpack_from(">I", hdr, nrti + 8)[0] == stock_lcod
    struct.pack_into(">I", hdr, nrti + 8, lcod)

    return bytes(hdr) + bytes(out_cs), lcod


def generate_virtual_3x2_r3d_mov(n_frames: int = 3) -> dict[str, Any]:
    src_path = resolve_source_r3d()
    if src_path is None:
        raise FileNotFoundError("ZR_Skin_Tone_Couple.mov not found")

    UNPACKED_DIR.mkdir(parents=True, exist_ok=True)
    out_dir = UNPACKED_DIR / "ZR_Virtual_OpenGate_6048x4032.R3D"
    out_dir.mkdir(parents=True, exist_ok=True)
    # Use `.R3D` extension so REDR3D-x64.dll / DaVinci Resolve / REDline open it as NR3D directly
    out_r3d = out_dir / "ZR_Virtual_OpenGate_6048x4032.R3D"

    with src_path.open("rb") as f:
        prefix = bytearray(f.read(0x80200))
        stock_frames = [f.read(STOCK_SAMPLE_BYTES) for _ in range(n_frames)]

    og_results = [transform_frame_to_3x2_opengate(fr) for fr in stock_frames]
    og_frames = [r[0] for r in og_results]
    og_sample_bytes = len(og_frames[0])
    if any(len(fr) != og_sample_bytes for fr in og_frames):
        raise ValueError("Expected constant transformed frame byte size across frames")

    # Replace audio/tmcd tracks (0xc92..0x117e) with a `free` atom so moov & NCTG offsets stay intact
    dead_span = 0x117E - 0x0C92
    struct.pack_into(">I4s", prefix, 0x0C92, dead_span, b"free")
    prefix[0x0C9A:0x117E] = b"\x00" * (dead_span - 8)

    # Update durations for n_frames (1001 ticks @ 24000 timescale)
    new_dur = n_frames * 1001
    struct.pack_into(">I", prefix, 0x1C + 24, new_dur)   # mvhd
    struct.pack_into(">I", prefix, 0x90 + 28, new_dur)   # tkhd
    struct.pack_into(">I", prefix, 0xF4 + 16, new_dur)   # elst
    struct.pack_into(">I", prefix, 0x118 + 24, new_dur)  # mdhd
    struct.pack_into(">I", prefix, 0x21A + 16, n_frames) # stts

    # Apply 3:2 dimensions to tkhd & stsd NR3D
    assert struct.unpack_from(">II", prefix, 0x90 + 84) == (6060 << 16, 3410 << 16)
    struct.pack_into(">II", prefix, 0x90 + 84, 6060 << 16, 4040 << 16)
    stsd_nr3d = prefix.find(b"NR3D", 0x1A1, 0x21A)
    assert stsd_nr3d != -1
    assert struct.unpack_from(">HH", prefix, stsd_nr3d + 28) == (6060, 3410)
    struct.pack_into(">HH", prefix, stsd_nr3d + 28, 6060, 4040)

    # Update stsz & co64
    assert prefix[0x24E + 4 : 0x24E + 8] == b"stsz"
    struct.pack_into(">II", prefix, 0x24E + 12, og_sample_bytes, n_frames)

    assert prefix[0x262 + 4 : 0x262 + 8] == b"co64"
    old_co64_size = struct.unpack_from(">I", prefix, 0x262)[0]
    new_co64_size = 16 + n_frames * 8
    free_after_co64 = old_co64_size - new_co64_size
    assert free_after_co64 >= 8
    struct.pack_into(">I4sII", prefix, 0x262, new_co64_size, b"co64", 0, n_frames)
    for i in range(n_frames):
        struct.pack_into(">Q", prefix, 0x262 + 16 + i * 8, 0x80200 + i * og_sample_bytes)
    free_pos = 0x262 + new_co64_size
    struct.pack_into(">I4s", prefix, free_pos, free_after_co64, b"free")
    prefix[free_pos + 8 : 0x262 + old_co64_size] = b"\x00" * (free_after_co64 - 8)

    # Update udta/NCDT/NCTG (0x11a0..0x37c7)
    nctg_start = 0x11A0
    t13 = prefix.find(b"\x00\x00\x00\x13\x00\x04\x00\x02", nctg_start, 0x37C7)
    assert t13 != -1
    struct.pack_into(">I", prefix, t13 + 8, n_frames)
    t23 = prefix.find(b"\x00\x00\x00\x23\x00\x03\x00\x01", nctg_start, 0x37C7)
    assert t23 != -1 and struct.unpack_from(">H", prefix, t23 + 8)[0] == 3402
    struct.pack_into(">H", prefix, t23 + 8, 4032)
    t101 = prefix.find(b"\x00\x00\x01\x01\x00\x03\x00\x04", nctg_start, 0x37C7)
    assert t101 != -1 and list(struct.unpack_from(">4H", prefix, t101 + 8)) == [160, 120, 1920, 1080]
    struct.pack_into(">4H", prefix, t101 + 8, 160, 120, 1920, 1280)
    t1b = prefix.find(b"\x02\x00\x00\x1b\x00\x03\x00\x07", nctg_start, 0x37C7)
    assert t1b != -1 and list(struct.unpack_from(">7H", prefix, t1b + 8)) == [6, 6064, 4040, 6064, 3416, 0, 312]
    struct.pack_into(">7H", prefix, t1b + 8, 11, 6064, 4040, 6064, 4040, 0, 0)

    # IMPORTANT: `mdat` at 0x80000 is a 32-bit QuickTime atom header (`>I` size at 0x80000).
    # Zero out 0x80008..0x80010 so no stale size bytes remain.
    mdat_total_bytes = 0x200 + len(og_frames) * og_sample_bytes
    assert prefix[0x80004:0x80008] == b"mdat"
    struct.pack_into(">I", prefix, 0x80000, mdat_total_bytes)
    prefix[0x80008:0x80010] = b"\x00" * 8

    with out_r3d.open("wb") as out_f:
        out_f.write(prefix)
        for fr in og_frames:
            out_f.write(fr)

    # Re-read and verify output metadata
    with out_r3d.open("rb") as vf:
        vhead = vf.read(0x90000)

    vstsd_w, vstsd_h = struct.unpack_from(">HH", vhead, stsd_nr3d + 28)
    vtkhd_w, vtkhd_h = [x >> 16 for x in struct.unpack_from(">II", vhead, 0x90 + 84)]
    vnctg_h = struct.unpack_from(">H", vhead, t23 + 8)[0]
    vcrop_7 = list(struct.unpack_from(">7H", vhead, t1b + 8))
    vmdat = struct.unpack_from(">I", vhead, 0x80000)[0]
    nrmt_h_off = vhead.find(b"NRMT\x01\x10\x01\x01\x00", 0x80200)
    ifd45_off = vhead.find(b"\x45\x00\x03\x00\x04\x00\x00\x00", 0x80200)
    ff12_abs_off = vhead.find(b"\xff\x12\x00\x27", 0x80600)
    vnrmt_h = struct.unpack_from(">I", vhead, nrmt_h_off + 9)[0]
    vifd45 = list(struct.unpack_from("<4H", vhead, ifd45_off + 8))
    vtico_w, vtico_h = struct.unpack_from(">HH", vhead, ff12_abs_off + 12)

    assert vmdat == mdat_total_bytes
    assert (vstsd_w, vstsd_h) == (6060, 4040)
    assert (vtkhd_w, vtkhd_h) == (6060, 4040)
    assert vnctg_h == 4032
    assert vcrop_7 == [11, 6064, 4040, 6064, 4040, 0, 0]
    assert vnrmt_h == 4040
    assert vifd45 == [6, 4, 6048, 4032]
    assert (vtico_w, vtico_h) == (6060, 4040)

    result = {
        "DO_NOT_FLASH": True,
        "emulator_only": True,
        "output_virtual_3x2_r3d_file": str(out_r3d),
        "output_file_size_bytes": out_r3d.stat().st_size,
        "frames_generated": n_frames,
        "frame_size_bytes_3x2": og_sample_bytes,
        "lcod_bytes": og_results[0][1],
        "mdat_atom_bytes": vmdat,
        "tico_raw_vertical_slices_per_frame": 64,
        "tail_slice_63_precinct_count": 2,
        "verified_3x2_headers_in_generated_file": {
            "tkhd_track_dims": [vtkhd_w, vtkhd_h],
            "stsd_nr3d_coded_dims": [vstsd_w, vstsd_h],
            "nctg_active_dims": [6048, vnctg_h],
            "nctg_preview_dims_3x2": [1920, 1280],
            "nctg_sensor_crop_7u16": vcrop_7,
            "nrmt_01100100_01100101_coded_dims": [6060, vnrmt_h],
            "nrmt_ifd_tag_0x0045_active_rect": vifd45,
            "intopix_tico_ff12_coded_dims": [vtico_w, vtico_h],
        },
        "status": "VIRTUAL_3X2_OPENGATE_R3D_SAMPLE_READY",
    }
    print(json.dumps(result, indent=2))
    return result


def run_self_test() -> int:
    """Verify 64-slice / 2-precinct-tail frame transformation against a synthetic 54-slice frame."""
    def make_precinct(lprc: int, fill: int) -> bytes:
        return lprc.to_bytes(3, "big") + bytes([3, 1]) + b"\xff\xff\xff\xff\xff\xff\xc0" + bytes([fill]) * lprc

    def make_full_slice(idx: int) -> bytes:
        body = b"".join(make_precinct(32, (idx + p) & 0xFF) for p in range(16))
        return b"\xff\x20\x00\x04" + struct.pack(">H", idx) + body

    tail_5prc = b"\xff\x20\x00\x04" + struct.pack(">H", 53) + b"".join(make_precinct(32, 0xAA + p) for p in range(5)) + b"\xff\x11"

    cs_hdr = bytearray(b"\xff\x10\xff\x50\x00\x22" + b"CONTACT_INTOPIX".ljust(32, b"\x00"))
    ff12 = bytearray(b"\xff\x12\x00\x27" + bytes(37))
    struct.pack_into(">HH", ff12, 12, 6060, 3410)
    cs_hdr.extend(ff12)

    all_slices = b"".join(make_full_slice(i) for i in range(53)) + tail_5prc
    stock_lcod = len(cs_hdr) + len(all_slices)
    struct.pack_into(">I", cs_hdr, len(cs_hdr) - len(ff12) + 4, stock_lcod)

    hdr = bytearray(0x400)
    hdr[4:8] = b"NRAW"
    hdr[0x20 : 0x20 + 9] = b"NRMT\x01\x10\x01\x01\x00"
    struct.pack_into(">I", hdr, 0x29, 3410)
    hdr[0x40 : 0x40 + 8] = b"\x45\x00\x03\x00\x04\x00\x00\x00"
    struct.pack_into("<4H", hdr, 0x48, 6, 4, 6048, 3402)
    hdr[0x60 : 0x60 + 4] = b"0100"
    struct.pack_into("<I", hdr, 0x64, stock_lcod)
    hdr[0x80 : 0x88] = b"NRTI0100"
    struct.pack_into(">I", hdr, 0x88, stock_lcod)

    out_fr, out_lcod = transform_frame_to_3x2_opengate(bytes(hdr) + bytes(cs_hdr) + all_slices)
    assert len(out_fr) % 0x400 == 0
    assert struct.unpack_from(">I", out_fr, 0)[0] == len(out_fr)
    assert struct.unpack_from(">I", out_fr, 0x29)[0] == 4040
    assert list(struct.unpack_from("<4H", out_fr, 0x48)) == [6, 4, 6048, 4032]
    assert struct.unpack_from("<I", out_fr, 0x64)[0] == out_lcod
    assert struct.unpack_from(">I", out_fr, 0x88)[0] == out_lcod

    out_cs = out_fr[0x400:]
    assert out_cs[out_lcod - 2 : out_lcod] == b"\xff\x11"
    s_offs = []
    pos = len(cs_hdr)
    while True:
        hit = out_cs.find(b"\xff\x20\x00\x04", pos, out_lcod)
        if hit == -1:
            break
        s_offs.append(hit)
        pos = hit + 4
    assert len(s_offs) == 64
    for i, off in enumerate(s_offs):
        assert struct.unpack_from(">H", out_cs, off + 4)[0] == i
        sl = out_cs[off : (s_offs[i + 1] if i + 1 < 64 else out_lcod - 2)]
        expected_prc = 16 if i < 63 else 2
        assert len(_parse_precincts(sl)) == expected_prc, f"Slice {i} expected {expected_prc} precincts"

    print("[PASS] Verified 64-slice (63x16 + 1x2 tail precincts), 0xFF11 EOC, and 3:2 NRMT/FF12 transform.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Virtual 3:2 Open Gate .R3D sample generator & self-test")
    ap.add_argument("--self-test", action="store_true", help="Run synthetic 64-slice / 2-precinct tail self-test")
    ap.add_argument("--frames", type=int, default=3, help="Number of frames to generate (default: 3)")
    args = ap.parse_args()
    if args.self_test:
        return run_self_test()
    generate_virtual_3x2_r3d_mov(n_frames=args.frames)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
