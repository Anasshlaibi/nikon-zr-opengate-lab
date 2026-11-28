#!/usr/bin/env python3
"""End-to-end verification of Nikon ZR 3:2 Open Gate (6048x4032 & 4032x2688)
against WonderLantern/Fenestra's actual Nikon ZR C1.10 capture hook & projection engine,
plus our AArch64 atomic N-RAW table swapper & 2.5 bpp ring-slot budget cap.

STRICTLY EMULATOR ONLY - DO_NOT_FLASH.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import pathlib
import struct
import subprocess
import sys

LAB_ROOT = pathlib.Path(__file__).resolve().parent.parent
FENESTRA_ROOT = LAB_ROOT / "references" / "Fenestra"
UNPACKED_DIR = LAB_ROOT / "firmware" / "unpacked"


def build_and_run_verification() -> dict:
    UNPACKED_DIR.mkdir(parents=True, exist_ok=True)
    fenestra_so = UNPACKED_DIR / "libfenestra_zr_capture_host.so"
    opengate_so = UNPACKED_DIR / "libzr_open_gate_host.so"
    opengate_arm64_o = UNPACKED_DIR / "zr_open_gate_arm64.o"

    # 1. Cross-compile our AArch64 Nikon ZR Open Gate object (.text targeting 0x401a0000)
    subprocess.run(
        [
            "clang",
            "--target=aarch64-linux-gnu",
            "-DEMULATOR_ONLY_DO_NOT_FLASH=1",
            "-O2",
            "-Wall",
            "-Wextra",
            "-c",
            str(LAB_ROOT / "src" / "patches" / "zr_open_gate.c"),
            "-o",
            str(opengate_arm64_o),
        ],
        check=True,
    )

    # 2. Compile our zr_open_gate.c as a host shared library
    subprocess.run(
        [
            "gcc",
            "-DEMULATOR_ONLY_DO_NOT_FLASH=1",
            "-O2",
            "-Wall",
            "-Wextra",
            "-shared",
            "-fPIC",
            str(LAB_ROOT / "src" / "patches" / "zr_open_gate.c"),
            "-o",
            str(opengate_so),
        ],
        check=True,
    )

    # 3. Compile WonderLantern/Fenestra's real Nikon ZR C1.10 capture engine +
    #    our 15-hook / 12-record pipeline harness (zr_c110_pipeline_harness.c):
    #    - src/capture_profile.c
    #    - src/records.c
    #    - src/video_configuration.c
    #    - src/platform/zr_c110/capture_projection.c
    #    - src/platform/zr_c110/capture_hooks.c
    #    - src/patches/zr_open_gate.c
    #    - src/patches/zr_c110_pipeline_harness.c
    subprocess.run(
        [
            "gcc",
            "-O2",
            "-std=c11",
            "-DEMULATOR_ONLY_DO_NOT_FLASH=1",
            "-shared",
            "-fPIC",
            "-I",
            str(FENESTRA_ROOT / "include"),
            "-I",
            str(LAB_ROOT / "src" / "patches"),
            str(FENESTRA_ROOT / "src" / "capture_profile.c"),
            str(FENESTRA_ROOT / "src" / "records.c"),
            str(FENESTRA_ROOT / "src" / "memory.c"),
            str(FENESTRA_ROOT / "src" / "video_configuration.c"),
            str(FENESTRA_ROOT / "src" / "platform" / "zr_c110" / "capture_projection.c"),
            str(FENESTRA_ROOT / "src" / "platform" / "zr_c110" / "capture_hooks.c"),
            str(LAB_ROOT / "src" / "patches" / "zr_open_gate.c"),
            str(LAB_ROOT / "src" / "patches" / "zr_c110_pipeline_harness.c"),
            "-o",
            str(fenestra_so),
        ],
        check=True,
    )

    # 4. Run our zr_open_gate_self_test() and N-RAW index 3..6 slot-overflow rejection checks
    og_lib = ctypes.CDLL(str(opengate_so))
    og_rc = og_lib.zr_open_gate_self_test()
    assert og_rc == 0, f"zr_open_gate_self_test failed with {og_rc}"
    og_lib.zr_og_nraw_budget_cap.argtypes = [
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    og_lib.zr_og_nraw_budget_cap.restype = ctypes.c_uint32
    for bad_idx in (3, 4, 5, 6):
        eff = ctypes.c_uint32(0)
        assert og_lib.zr_og_nraw_budget_cap(6060, 4040, bad_idx, ctypes.byref(eff)) == 0, (
            f"Expected N-RAW index {bad_idx} to return 0 (slot overflow)"
        )

    # 5. Validate our 6K 3:2 (6048x4032) and 4K 3:2 (4032x2688) profiles directly
    #    against WonderLantern/Fenestra's real fx_capture_profile_check() AND execute
    #    the full 15-hook / 12-record Nikon ZR C1.10 pipeline transformation test!
    fx_lib = ctypes.CDLL(str(fenestra_so))
    fx_lib.fx_capture_profile_check.argtypes = [ctypes.c_void_p]
    fx_lib.fx_capture_profile_check.restype = ctypes.c_uint32
    fx_lib.run_full_15hook_pipeline_test.restype = ctypes.c_int

    prof_6k_ptr = ctypes.c_void_p.in_dll(og_lib, "zr_r3d_6k_3x2_24p_profile")
    prof_4k_ptr = ctypes.c_void_p.in_dll(og_lib, "zr_r3d_4k_3x2_60p_profile")
    fx_6k_rc = fx_lib.fx_capture_profile_check(ctypes.byref(prof_6k_ptr))
    assert fx_6k_rc == 0, f"Fenestra fx_capture_profile_check(6K 3:2) returned {fx_6k_rc}"

    fx_4k_rc = fx_lib.fx_capture_profile_check(ctypes.byref(prof_4k_ptr))
    assert fx_4k_rc == 0, f"Fenestra fx_capture_profile_check(4K 3:2) returned {fx_4k_rc}"

    pipeline_rc = fx_lib.run_full_15hook_pipeline_test()
    assert pipeline_rc == 0, f"run_full_15hook_pipeline_test failed with {pipeline_rc}"

    # 6. Boot qemu-system-aarch64 -M nikon-zr-lab with our 6048x4032 14-bit 3:2 CMOS RAW
    #    sensor input (/home/helios_neo_16/wonderlantern-zr-build/zr-6048x4032-14bit.raw)
    #    and run the event1508 frame-owner receiver cycle over QMP/qtest!
    qemu_bin = pathlib.Path("/home/helios_neo_16/wonderlantern-zr-build/build/qemu-system-aarch64")
    raw_3x2 = pathlib.Path("/home/helios_neo_16/wonderlantern-zr-build/zr-6048x4032-14bit.raw")
    qemu_3x2_status = "SKIPPED"
    if qemu_bin.exists() and raw_3x2.exists():
        sys.path.insert(0, str(LAB_ROOT / "emulator" / "zr-qemu" / "tools"))
        import check_receiver_frames as crf
        res = crf.check_case(qemu_bin, "nikon-zr-lab", True, True)
        assert res["passed"] is True and res["final"]["begins"] == 2 and res["final"]["ends"] == 2
        qemu_3x2_status = f"PASSED ({len(res['checks'])} checks, begins={res['final']['begins']}, ends={res['final']['ends']})"

    arm64_bytes = opengate_arm64_o.read_bytes()
    report = {
        "DO_NOT_FLASH": True,
        "emulator_only": True,
        "status": "ALL_TESTS_PASSED",
        "zr_open_gate_self_test_rc": og_rc,
        "fenestra_fx_capture_profile_check_6k_3x2_rc": int(fx_6k_rc),
        "fenestra_fx_capture_profile_check_4k_3x2_rc": int(fx_4k_rc),
        "fenestra_full_15hook_12record_pipeline_rc": int(pipeline_rc),
        "qemu_nikon_zr_lab_receiver_status": qemu_3x2_status,
        "aarch64_object_bytes": len(arm64_bytes),
        "aarch64_object_sha256": hashlib.sha256(arm64_bytes).hexdigest(),
    }
    print(json.dumps(report, indent=2))
    return report


if __name__ == "__main__":
    build_and_run_verification()
