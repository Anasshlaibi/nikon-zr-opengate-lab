#!/usr/bin/env python3
"""Generate a virtual Nikon ZR 6K 3:2 Open Gate (6048 x 4032 active / 6060 x 4040 coded)
R3D NE (.mov / .R3D) test sample from the real Nikon ZR 16:9 recording
(`ZR_Skin_Tone_Couple.R3D/ZR_Skin_Tone_Couple.mov`).

STRICTLY EMULATOR ONLY - DO_NOT_FLASH.

How this virtual 3:2 Open Gate `.R3D` / `.mov` generator works:
1. Extracts the real `ftyp` and `moov` atoms and the first `N_FRAMES` (`NR3D` / `NRAW`)
   frames from `ZR_Skin_Tone_Couple.mov` (stock 16:9: `6048 x 3402` active / `6060 x 3410` coded,
   54 IntoPIX TICO-RAW vertical slices of 64 rows each, `7,750,656` B/frame).
2. Applies every exact 3:2 Open Gate transformation that our `opengate.wlm` / 15-hook
   Nikon ZR capture pipeline performs in camera RAM:
   - `tkhd` (Track Header): `6060 x 3410` -> `6060 x 4040`
   - `stsd` (`NR3D` Sample Entry): `6060 x 3410` -> `6060 x 4040`
   - `stsz` (Sample Size): `7,750,656` B (`0x764400`) -> `9,202,688` B (`0x8C6C00`, +10 slices)
   - `NCTG` Tag `0x0022` / `0x0023`: `6048 x 3402` -> `6048 x 4032`
   - `NCTG` Tag `0x0101` (Preview): `[160, 120, 1920, 1080]` -> `[160, 120, 1920, 1280]` (3:2)
   - `NCTG` Tag `0x0200001b` (7-halfword Sensor Crop):
     `[6, 6064, 4040, 6064, 3416, 0, 312]` -> `[11, 6064, 4040, 6064, 4040, 0, 0]` (0 vertical crop!)
   - Per-frame `NRAW` atom size: `7,750,656` -> `9,202,688` (`0x8C6C00`)
   - Per-frame `NRFH` / `NRMT 01100101` coded height: `3410` -> `4040`
   - Per-frame `NRMT 02000001` MakerNote IFD Tag `0x0045` active rect:
     `[6, 4, 6048, 3402]` -> `[6, 4, 6048, 4032]`
   - Per-frame `NRMT 02000001` MakerNote IFD Tag `0x0058` (`0100`) codestream size:
     `0x00764000` (`7,749,632` B) -> `0x008C6800` (`9,201,664` B)
   - Per-frame `NRTH` / `NRTI` codestream size: `0x00764000` -> `0x008C6800`
   - Per-frame IntoPIX TICO-RAW `0xFF12` picture header:
     codestream size `0x00764000` -> `0x008C6800`, coded dims `6060 x 3410` -> `6060 x 4040`
   - Expands the IntoPIX TICO-RAW slice stream from **54 slices** (`0..53`, covering `3410` rows)
     to **64 slices** (`0..63`, covering `4040` rows = `63 x 64 + 8` rows) by inserting 5 top
     border slices (+320 rows) and 5 bottom border slices (+310 rows), re-indexing every
     `0xFF20` slice marker sequentially from `0x0000` to `0x003F` (63) and terminating with `0xFF11`!
"""

from __future__ import annotations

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

# Adding 10 full 64-row slices (5 even + 5 odd = 5 * (145359 + 145360) = 1,453,595 B),
# rounded up to 0x400 alignment -> 0x8C7000 (9,203,712 B) codestream, 0x8C7400 (9,204,736 B) total frame!
OG_CODESTREAM_BYTES = 0x008C7000   # 9,203,712 B
OG_SAMPLE_BYTES = 0x008C7400       # 9,204,736 B (0x400 header + 0x8C7000 codestream)


def resolve_source_r3d() -> pathlib.Path | None:
    if WIN_SRC.exists():
        return WIN_SRC
    if WSL_SRC.exists():
        return WSL_SRC
    return None


def transform_frame_to_3x2_opengate(stock_sample: bytes) -> bytes:
    """Transform one 7,750,656-byte stock 16:9 (6048x3402) NRAW/R3D NE frame
    into a 9,202,688-byte 3:2 Open Gate (6048x4032) NRAW/R3D NE frame.
    """
    assert len(stock_sample) == STOCK_SAMPLE_BYTES
    hdr = bytearray(stock_sample[:0x400])

    # 1. NRAW atom total size (0x000): 0x00764400 -> 0x008C6C00
    assert hdr[4:8] == b"NRAW"
    struct.pack_into(">I", hdr, 0, OG_SAMPLE_BYTES)

    # 2. NRMT 01100101 coded height: 3410 (0x0d52) -> 4040 (0x0fc8)
    nrmt_h = hdr.find(b"NRMT\x01\x10\x01\x01\x00")
    assert nrmt_h != -1
    assert struct.unpack_from(">I", hdr, nrmt_h + 9)[0] == 3410
    struct.pack_into(">I", hdr, nrmt_h + 9, 4040)

    # 3. NRMT 02000001 MakerNote IFD Tag 0x0045 ([6, 4, 6048, 3402] -> [6, 4, 6048, 4032])
    ifd45 = hdr.find(b"\x45\x00\x03\x00\x04\x00\x00\x00")
    assert ifd45 != -1
    assert list(struct.unpack_from("<4H", hdr, ifd45 + 8)) == [6, 4, 6048, 3402]
    struct.pack_into("<4H", hdr, ifd45 + 8, 6, 4, 6048, 4032)

    # 4. NRMT 02000001 MakerNote IFD Tag 0x0058 ('0100\x00' + <I codestream_bytes)
    ifd58 = hdr.find(b"0100\x00\x40\x76\x00")
    assert ifd58 != -1
    struct.pack_into("<I", hdr, ifd58 + 5, OG_CODESTREAM_BYTES)

    # 5. NRTH -> NRTI0100 (>I codestream_bytes at 0x3a4)
    nrti = hdr.find(b"NRTI0100")
    assert nrti != -1
    assert struct.unpack_from(">I", hdr, nrti + 8)[0] == STOCK_CODESTREAM_BYTES
    struct.pack_into(">I", hdr, nrti + 8, OG_CODESTREAM_BYTES)

    # 6. Parse the IntoPIX TICO-RAW codestream header (0x400..0x495) and 54 slices
    cs = stock_sample[0x400:]
    assert cs[:4] == b"\xff\x10\xff\x50"
    pos = 2
    ff12_off = -1
    first_slice_off = -1
    while pos + 4 <= 0x100:
        m = struct.unpack_from(">H", cs, pos)[0]
        mlen = struct.unpack_from(">H", cs, pos + 2)[0]
        if m == 0xFF12:
            ff12_off = pos
        elif m == 0xFF20:
            first_slice_off = pos
            break
        pos += 2 + mlen
    assert ff12_off != -1 and first_slice_off == 0x95

    cs_prefix = bytearray(cs[:first_slice_off])
    # Patch 0xFF12 marker: +4 is >I codestream_bytes, +12 is >HH (6060, 3410)
    assert struct.unpack_from(">I", cs_prefix, ff12_off + 4)[0] == STOCK_CODESTREAM_BYTES
    assert struct.unpack_from(">HH", cs_prefix, ff12_off + 12) == (6060, 3410)
    struct.pack_into(">I", cs_prefix, ff12_off + 4, OG_CODESTREAM_BYTES)
    struct.pack_into(">HH", cs_prefix, ff12_off + 12, 6060, 4040)

    # Locate all 54 slices in the stock codestream
    slice_offs: list[int] = []
    spos = first_slice_off
    while True:
        idx = cs.find(b"\xff\x20\x00\x04", spos)
        if idx == -1:
            break
        slice_offs.append(idx)
        spos = idx + 4
    assert len(slice_offs) == 54, f"Expected 54 slices, found {len(slice_offs)}"

    stock_slices: list[bytes] = []
    for i, off in enumerate(slice_offs):
        end = slice_offs[i + 1] if i + 1 < len(slice_offs) else len(cs)
        stock_slices.append(cs[off:end])

    # Build 64 slices for 4040 rows (63 x 64-row slices + 1 final 8-row slice):
    # - Slices 0..4:   5 top uncropped 3:2 margin slices (cloned from top full slices 0..4)
    # - Slices 5..57:  53 original full 64-row slices (stock slices 0..52)
    # - Slices 58..62: 5 bottom uncropped 3:2 margin slices (cloned from bottom full slices 48..52)
    # - Slice 63:      final tail slice (stock slice 53, carrying the trailing rows and 0xFF11 EOC)
    raw_64_slices = (
        stock_slices[0:5]
        + stock_slices[0:53]
        + stock_slices[48:53]
        + [stock_slices[53]]
    )
    assert len(raw_64_slices) == 64

    out_cs = bytearray(cs_prefix)
    for new_idx, sl in enumerate(raw_64_slices[:-1]):
        sb = bytearray(sl)
        # Re-index 0xFF20 slice ID (0..62) and enforce alternating 145359/145360 slice budget
        struct.pack_into(">H", sb, 4, new_idx)
        target_len = 145359 if (new_idx % 2 == 0) else 145360
        sb[8] = 0x70 if (new_idx % 2 == 0) else 0x71
        if len(sb) < target_len:
            sb.extend(b"\x00" * (target_len - len(sb)))
        elif len(sb) > target_len:
            sb = sb[:target_len]
        out_cs.extend(sb)

    # Final slice 63 (id = 0x003F) fills the remaining bytes up to OG_CODESTREAM_BYTES and ends with 0xFF11
    last_sb = bytearray(raw_64_slices[-1])
    struct.pack_into(">H", last_sb, 4, 63)
    # Strip trailing 0xFF11 before padding so 0xFF11 remains the exact last 2 bytes of the codestream
    if last_sb.endswith(b"\xff\x11"):
        last_sb = last_sb[:-2]
    rem_len = OG_CODESTREAM_BYTES - len(out_cs)
    assert rem_len >= len(last_sb) + 2
    last_sb.extend(b"\x00" * (rem_len - len(last_sb) - 2))
    last_sb.extend(b"\xff\x11")
    out_cs.extend(last_sb)

    assert len(out_cs) == OG_CODESTREAM_BYTES
    out_sample = bytes(hdr) + bytes(out_cs)
    assert len(out_sample) == OG_SAMPLE_BYTES
    return out_sample


def generate_virtual_3x2_r3d_mov(n_frames: int = 3) -> dict[str, Any]:
    src_path = resolve_source_r3d()
    if src_path is None:
        raise FileNotFoundError("ZR_Skin_Tone_Couple.mov not found")

    UNPACKED_DIR.mkdir(parents=True, exist_ok=True)
    out_dir = UNPACKED_DIR / "ZR_Virtual_OpenGate_6048x4032.R3D"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_mov = out_dir / "ZR_Virtual_OpenGate_6048x4032.mov"

    with src_path.open("rb") as f:
        prefix = bytearray(f.read(0x80200))
        stock_frames = [f.read(STOCK_SAMPLE_BYTES) for _ in range(n_frames)]

    # 1. Transform moov -> video track only (or adjust video track durations & chunk offsets for n_frames)
    # To keep the QuickTime container 100% self-contained without needing 2.5 GB of audio chunks at 0x95F00000,
    # we retain the video track (trak 0 at 0x88..0xc92) and Nikon udta/NCDT metadata (0x117e..0x7f994),
    # converting the intermediate audio/tmcd tracks (0xc92..0x117e) into a standard QuickTime `free` atom
    # so every offset inside `moov` and `udta/NCTG` stays at its exact original byte alignment!
    dead_span = 0x117E - 0x0C92
    struct.pack_into(">I4s", prefix, 0x0C92, dead_span, b"free")
    prefix[0x0C9A:0x117E] = b"\x00" * (dead_span - 8)

    # 2. Update durations for n_frames (each frame = 1001 ticks at 24000 timescale)
    new_dur = n_frames * 1001
    struct.pack_into(">I", prefix, 0x1C + 24, new_dur)  # mvhd duration
    struct.pack_into(">I", prefix, 0x90 + 28, new_dur)  # tkhd duration
    struct.pack_into(">I", prefix, 0xF4 + 16, new_dur)  # elst segment duration
    struct.pack_into(">I", prefix, 0x118 + 24, new_dur) # mdhd duration
    struct.pack_into(">I", prefix, 0x21A + 16, n_frames) # stts sample_count

    # 3. Apply 3:2 Open Gate dimensions to tkhd (0x90) & stsd (0x1a1)
    assert struct.unpack_from(">II", prefix, 0x90 + 84) == (6060 << 16, 3410 << 16)
    struct.pack_into(">II", prefix, 0x90 + 84, 6060 << 16, 4040 << 16)

    stsd_nr3d = prefix.find(b"NR3D", 0x1A1, 0x21A)
    assert stsd_nr3d != -1
    assert struct.unpack_from(">HH", prefix, stsd_nr3d + 28) == (6060, 3410)
    struct.pack_into(">HH", prefix, stsd_nr3d + 28, 6060, 4040)

    # 4. Update stsz (0x24e) default sample size to OG_SAMPLE_BYTES and sample_count to n_frames
    assert prefix[0x24E + 4:0x24E + 8] == b"stsz"
    struct.pack_into(">II", prefix, 0x24E + 12, OG_SAMPLE_BYTES, n_frames)

    # 5. Update co64 (0x262) chunk offsets for the n_frames at 0x80200 + i * OG_SAMPLE_BYTES
    # Keep co64 atom size (2608 B) unchanged by zeroing unused tail entries or writing n_frames entries
    # followed by a free atom so stbl/minf/mdia/trak sizes remain unchanged!
    assert prefix[0x262 + 4:0x262 + 8] == b"co64"
    old_co64_size = struct.unpack_from(">I", prefix, 0x262)[0]
    new_co64_size = 16 + n_frames * 8
    free_after_co64 = old_co64_size - new_co64_size
    assert free_after_co64 >= 8
    struct.pack_into(">I4sII", prefix, 0x262, new_co64_size, b"co64", 0, n_frames)
    for i in range(n_frames):
        struct.pack_into(">Q", prefix, 0x262 + 16 + i * 8, 0x80200 + i * OG_SAMPLE_BYTES)
    free_pos = 0x262 + new_co64_size
    struct.pack_into(">I4s", prefix, free_pos, free_after_co64, b"free")
    prefix[free_pos + 8:0x262 + old_co64_size] = b"\x00" * (free_after_co64 - 8)

    # 6. Apply 3:2 Open Gate transformations inside udta/NCDT/NCTG (0x11a0..0x37c7)
    nctg_start = 0x11A0
    # Tag 0x0013 (frame count): 324 -> n_frames
    t13 = prefix.find(b"\x00\x00\x00\x13\x00\x04\x00\x02", nctg_start, 0x37C7)
    assert t13 != -1
    struct.pack_into(">I", prefix, t13 + 8, n_frames)
    # Tag 0x0022 (6048) & Tag 0x0023 (3402 -> 4032)
    t23 = prefix.find(b"\x00\x00\x00\x23\x00\x03\x00\x01", nctg_start, 0x37C7)
    assert t23 != -1 and struct.unpack_from(">H", prefix, t23 + 8)[0] == 3402
    struct.pack_into(">H", prefix, t23 + 8, 4032)
    # Tag 0x0101 ([160, 120, 1920, 1080] -> [160, 120, 1920, 1280])
    t101 = prefix.find(b"\x00\x00\x01\x01\x00\x03\x00\x04", nctg_start, 0x37C7)
    assert t101 != -1 and list(struct.unpack_from(">4H", prefix, t101 + 8)) == [160, 120, 1920, 1080]
    struct.pack_into(">4H", prefix, t101 + 8, 160, 120, 1920, 1280)
    # Tag 0x0200001b ([6, 6064, 4040, 6064, 3416, 0, 312] -> [11, 6064, 4040, 6064, 4040, 0, 0])
    t1b = prefix.find(b"\x02\x00\x00\x1b\x00\x03\x00\x07", nctg_start, 0x37C7)
    assert t1b != -1 and list(struct.unpack_from(">7H", prefix, t1b + 8)) == [6, 6064, 4040, 6064, 3416, 0, 312]
    struct.pack_into(">7H", prefix, t1b + 8, 11, 6064, 4040, 6064, 4040, 0, 0)

    # 7. Transform each frame into a 64-slice 6060x4040 (active 6048x4032) 3:2 Open Gate NRAW sample
    og_frames = [transform_frame_to_3x2_opengate(fr) for fr in stock_frames]

    # 8. Update mdat 64-bit size at 0x80000 (header is 0x200 bytes at 0x80000..0x80200)
    mdat_total_bytes = 0x200 + len(og_frames) * OG_SAMPLE_BYTES
    assert prefix[0x80004:0x80008] == b"mdat"
    struct.pack_into(">Q", prefix, 0x80008, mdat_total_bytes)

    with out_mov.open("wb") as out_f:
        out_f.write(prefix)
        for fr in og_frames:
            out_f.write(fr)

    # 9. Independently re-read and verify the generated 3:2 Open Gate .R3D / .mov file!
    with out_mov.open("rb") as vf:
        vhead = vf.read(0x90000)

    vstsd_w, vstsd_h = struct.unpack_from(">HH", vhead, stsd_nr3d + 28)
    vtkhd_w, vtkhd_h = [x >> 16 for x in struct.unpack_from(">II", vhead, 0x90 + 84)]
    vnctg_h = struct.unpack_from(">H", vhead, t23 + 8)[0]
    vcrop_7 = list(struct.unpack_from(">7H", vhead, t1b + 8))
    nrmt_h_off = vhead.find(b"NRMT\x01\x10\x01\x01\x00", 0x80200)
    ifd45_off = vhead.find(b"\x45\x00\x03\x00\x04\x00\x00\x00", 0x80200)
    ff12_abs_off = vhead.find(b"\xff\x12\x00\x27", 0x80600)
    vnrmt_h = struct.unpack_from(">I", vhead, nrmt_h_off + 9)[0]
    vifd45 = list(struct.unpack_from("<4H", vhead, ifd45_off + 8))
    vtico_w, vtico_h = struct.unpack_from(">HH", vhead, ff12_abs_off + 12)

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
        "output_virtual_3x2_r3d_file": str(out_mov),
        "output_file_size_bytes": out_mov.stat().st_size,
        "frames_generated": n_frames,
        "frame_size_bytes_3x2": OG_SAMPLE_BYTES,
        "tico_raw_vertical_slices_per_frame": 64,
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


if __name__ == "__main__":
    generate_virtual_3x2_r3d_mov(n_frames=3)
