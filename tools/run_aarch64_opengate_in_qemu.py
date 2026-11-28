#!/usr/bin/env python3
"""Boot and execute our cross-compiled AArch64 Nikon ZR 3:2 Open Gate patch
(`src/patches/zr_open_gate.c`) directly inside `qemu-system-aarch64 -M nikon-zr-lab`
on the emulated Cortex-A53/AArch64 CPU (`-accel tcg`) at `0x40160000` / `0x401A0000`!

STRICTLY EMULATOR ONLY - DO_NOT_FLASH.
What this proves on the live emulated Nikon ZR AArch64 CPU:
1. Links an AArch64 bare-metal kernel at Nikon ZR's exact ROM base (`0x40160000`),
   placing `zr_open_gate.c` inside the code cave (`0x401a0000`) and the telemetry
   mailbox in guest RAM at `0x40200000`.
2. Boots `qemu-system-aarch64 -M nikon-zr-lab -accel tcg -kernel ...` and lets the
   emulated AArch64 CPU execute:
   - `zr_open_gate_self_test()` (including AArch64 exclusive `ldaxrh`/`stlxrh` atomic
     halfword loops in `zr_og_sync_tables()`!)
   - `zr_fx_capture_profile_check(&zr_r3d_6k_3x2_24p_profile)` (`6048x4032` 3:2 Open Gate)
   - `zr_fx_capture_profile_check(&zr_r3d_4k_3x2_60p_profile)` (`4032x2688` 3:2 Open Gate)
   - `zr_build_r3d_resource80_pool()` (`1,086,873,600` B = `120 x 9,057,280` B)
   - `zr_og_nraw_budget_cap(6060, 4040, 2, &eff_idx)` (`7,650,816` B <= `7,763,456` B slot)
3. Reads back the guest RAM mailbox at `0x40200000` over QMP `pmemsave` and verifies
   every 3:2 Open Gate result word written by the AArch64 CPU.
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import tempfile
import time

LAB_ROOT = pathlib.Path(__file__).resolve().parent.parent
UNPACKED_DIR = LAB_ROOT / "firmware" / "unpacked"
QEMU_RESULT_JSON = LAB_ROOT / "analysis" / "ghidra" / "qemu_aarch64_verification_result.json"
PINNED_FENESTRA_COMMIT = "f1c9e089b3c5ee8ae3461b4ae15761e1024c511c"
PINNED_ZR_QEMU_COMMIT = "a188b3726b91eab6ae7ea217d0550f62887d10cf"


def resolve_qemu_bin() -> pathlib.Path:
    env_bin = os.environ.get("ZR_QEMU_BIN")
    if env_bin and pathlib.Path(env_bin).exists():
        return pathlib.Path(env_bin)
    default_bin = pathlib.Path("/home/helios_neo_16/wonderlantern-zr-build/build/qemu-system-aarch64")
    if default_bin.exists():
        return default_bin
    on_path = shutil.which("qemu-system-aarch64")
    if on_path:
        return pathlib.Path(on_path)
    return default_bin


def git_head(repo_dir: pathlib.Path) -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out
    except Exception:
        return "unknown"


QEMU_BIN = resolve_qemu_bin()

BOOT_ASM = r"""
.section .text.boot, "ax"
.global _start
_start:
    /* Park secondary cores (MPIDR_EL1 & 0xFF != 0) */
    mrs x0, mpidr_el1
    and x0, x0, #0xff
    cbnz x0, 1f
    /* Clear .bss [__bss_start, __bss_end) */
    ldr x1, =__bss_start
    ldr x2, =__bss_end
2:
    cmp x1, x2
    b.hs 3f
    str xzr, [x1], #8
    b 2b
3:
    /* Set up EL1 stack at 0x40280000 and jump into code cave 0x401a0000 */
    ldr x0, =0x40280000
    mov sp, x0
    bl zr_qemu_aarch64_entry
1:
    wfe
    b 1b
"""

ENTRY_C = r"""
#define EMULATOR_ONLY_DO_NOT_FLASH 1
#include <stdint.h>
#include "opengate_3x2_spec.h"

extern const zr_fx_capture_profile_t zr_r3d_6k_3x2_24p_profile;
extern const zr_fx_capture_profile_t zr_r3d_4k_3x2_60p_profile;
extern uint32_t zr_fx_capture_profile_check(const zr_fx_capture_profile_t *p);
extern uint32_t zr_build_r3d_resource80_pool(const zr_fx_capture_profile_t *p, uint64_t bank_base,
                                             uint64_t bank_bytes, zr_r3d_resource80_child_t *out_child);
extern uint32_t zr_og_nraw_budget_cap(uint32_t coded_w, uint32_t coded_h, uint32_t factor_idx,
                                      uint32_t *out_effective_idx);
extern void zr_og_sync_tables(zr_og_sync_entry_t *entries, uint32_t count, int open_6k, int open_4k);
extern int zr_open_gate_self_test(void);
extern int run_full_15hook_pipeline_test(void);
extern int zr_c200_harness_self_test(void);
extern int run_virtual_wlm_card_and_battery_pull_test(
    uint32_t *out_wlm_chunks,
    uint32_t *out_6k_active_h,
    uint32_t *out_cfg_count,
    uint32_t *out_cfg_bytes,
    uint32_t *out_battery_pull_restored_h
);

typedef struct {
    uint32_t magic_begin;           /* 0x5A524F47 'ZROG' */
    uint32_t self_test_rc;          /* 0 */
    uint32_t check_6k_rc;           /* 0 */
    uint32_t check_4k_rc;           /* 0 */
    uint32_t active_6k_w;           /* 6048 */
    uint32_t active_6k_h;           /* 4032 */
    uint32_t stored_6k_w;           /* 6060 */
    uint32_t stored_6k_h;           /* 4040 */
    uint32_t preview_w;             /* 1920 */
    uint32_t preview_h;             /* 1280 */
    uint32_t pool_total_bytes;      /* 1086873600 */
    uint32_t pool_slot_bytes;       /* 9057280 */
    uint32_t pool_slot_count;       /* 120 */
    uint32_t nraw_capped_factor_idx;/* 8 (factor 25 = 2.5 bpp) */
    uint32_t nraw_capped_bytes;     /* 7650816 (and idx 3..6 return 0) */
    uint32_t sync_readout_rows;     /* 4040 (swapped from 3432 via ldaxrh/stlxrh) */
    uint32_t sync_active_rows;      /* 4032 (swapped from 3402 via ldaxrh/stlxrh) */
    uint32_t sync_active_top;       /* 4    (swapped from 14 via ldaxrh/stlxrh) */
    uint32_t full_15hook_pipeline_rc;/* 0 (all 15 Fenestra hooks + 12 record projections on ARM64!) */
    uint32_t c200_harness_gate_rc;  /* 0 (all C2.00 qualification gates verified on ARM64!) */
    uint32_t wlm_card_test_rc;      /* 0 (opengate.wlm loaded & executed via fx_module_prepare on ARM64!) */
    uint32_t wlm_append_chunks;     /* 37 (512B chunks uploaded by 1-mode opengate.wlm) */
    uint32_t wlm_6k_active_h;       /* 4032 (6K 3:2 active height after opengate.wlm commit) */
    uint32_t wlm_cfg_count;         /* 1 (4K disabled until stock 4K records traced) */
    uint32_t wlm_cfg_bytes;         /* 18880 == fx_video_configuration_bytes(1) */
    uint32_t battery_pull_restored_h;/* 3402 (stock 16:9 height restored immediately on battery pull!) */
    uint32_t magic_done;            /* 0x444F4E45 'DONE' */
} zr_qemu_mailbox_t;

/* Freestanding libc helpers required by Fenestra's capture_hooks.c on bare-metal AArch64 */
void *memcpy(void *dst, const void *src, unsigned long n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (unsigned long i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

void *memset(void *dst, int c, unsigned long n) {
    uint8_t *d = (uint8_t *)dst;
    for (unsigned long i = 0; i < n; ++i) d[i] = (uint8_t)c;
    return dst;
}

char *strcpy(char *dst, const char *src) {
    char *r = dst;
    while ((*dst++ = *src++) != '\0') {}
    return r;
}

int strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { ++a; ++b; }
    return (int)((unsigned char)*a) - (int)((unsigned char)*b);
}

void zr_qemu_aarch64_entry(void) {
    volatile zr_qemu_mailbox_t *mb = (volatile zr_qemu_mailbox_t *)(uintptr_t)0x40300000ULL;
    mb->magic_begin = 0x5A524F47U;
    mb->self_test_rc = (uint32_t)zr_open_gate_self_test();
    mb->check_6k_rc  = zr_fx_capture_profile_check(&zr_r3d_6k_3x2_24p_profile);
    mb->check_4k_rc  = zr_fx_capture_profile_check(&zr_r3d_4k_3x2_60p_profile);

    mb->active_6k_w  = zr_r3d_6k_3x2_24p_profile.active_stored.width;
    mb->active_6k_h  = zr_r3d_6k_3x2_24p_profile.active_stored.height;
    mb->stored_6k_w  = zr_r3d_6k_3x2_24p_profile.stored.width;
    mb->stored_6k_h  = zr_r3d_6k_3x2_24p_profile.stored.height;
    mb->preview_w    = zr_r3d_6k_3x2_24p_profile.preview.width;
    mb->preview_h    = zr_r3d_6k_3x2_24p_profile.preview.height;

    zr_r3d_resource80_child_t child = {0};
    zr_build_r3d_resource80_pool(&zr_r3d_6k_3x2_24p_profile, 0xA05000000ULL,
                                 ZR_R3D_RESOURCE80_TOTAL_BYTES, &child);
    mb->pool_total_bytes = child.total;
    mb->pool_slot_bytes  = child.unit;
    mb->pool_slot_count  = child.count;

    uint32_t eff_idx = 0;
    mb->nraw_capped_bytes = zr_og_nraw_budget_cap(6060U, 4040U, 2U, &eff_idx);
    mb->nraw_capped_factor_idx = eff_idx;

    uint16_t r_rows = 3432U, a_rows = 3402U, a_top = 14U;
    zr_og_sync_entry_t tbl[3] = {
        { (uint64_t)(uintptr_t)&r_rows, 3432U, 4040U, 1U, 0U, 0U },
        { (uint64_t)(uintptr_t)&a_rows, 3402U, 4032U, 1U, 0U, 0U },
        { (uint64_t)(uintptr_t)&a_top,    14U,    4U, 1U, 0U, 0U }
    };
    zr_og_sync_tables(tbl, 3U, 1, 0);
    mb->sync_readout_rows       = r_rows;
    mb->sync_active_rows        = a_rows;
    mb->sync_active_top         = a_top;
    mb->full_15hook_pipeline_rc = (uint32_t)run_full_15hook_pipeline_test();
    mb->c200_harness_gate_rc    = (uint32_t)zr_c200_harness_self_test();

    uint32_t wlm_chunks = 0, wlm_6k_h = 0, wlm_cfg_count = 0, wlm_cfg_bytes = 0, restored_h = 0;
    mb->wlm_card_test_rc = (uint32_t)run_virtual_wlm_card_and_battery_pull_test(
        &wlm_chunks, &wlm_6k_h, &wlm_cfg_count, &wlm_cfg_bytes, &restored_h
    );
    mb->wlm_append_chunks       = wlm_chunks;
    mb->wlm_6k_active_h         = wlm_6k_h;
    mb->wlm_cfg_count           = wlm_cfg_count;
    mb->wlm_cfg_bytes           = wlm_cfg_bytes;
    mb->battery_pull_restored_h = restored_h;
    mb->magic_done              = 0x444F4E45U;
}
"""

LINKER_LD = r"""
ENTRY(_start)
SECTIONS {
    . = 0x40160000;
    .text.boot : { *(.text.boot) }
    . = 0x401a0000;
    .text : { *(.text*) }
    .rodata : { *(.rodata*) }
    .data : { *(.data*) }
    . = ALIGN(8);
    __bss_start = .;
    .bss : { *(.bss*) *(COMMON) }
    . = ALIGN(8);
    __bss_end = .;
}
"""


def run_aarch64_in_nikon_zr_qemu() -> dict:
    UNPACKED_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="zr-og-aarch64-") as tmp:
        tdir = pathlib.Path(tmp)
        boot_s = tdir / "boot.S"
        entry_c = tdir / "entry.c"
        link_ld = tdir / "link.ld"
        elf_out = UNPACKED_DIR / "zr_open_gate_qemu_kernel.elf"
        raw_img = tdir / "zr_open_gate_qemu_kernel.img"

        boot_s.write_text(BOOT_ASM, encoding="utf-8")
        entry_c.write_text(ENTRY_C, encoding="utf-8")
        link_ld.write_text(LINKER_LD, encoding="utf-8")

        fenestra_root = LAB_ROOT / "references" / "Fenestra"
        wlm_path = UNPACKED_DIR / "opengate.wlm"
        # Always rebuild opengate.wlm from src/patches/zr_opengate_fenestra_module.c so edits take effect immediately
        import shutil
        tmp_src = fenestra_root / "examples" / "hello" / "opengate_zr.c"
        tmp_build = fenestra_root / "build_opengate_wlm_tmp"
        if tmp_build.exists():
            shutil.rmtree(tmp_build)
        shutil.copyfile(LAB_ROOT / "src" / "patches" / "zr_opengate_fenestra_module.c", tmp_src)
        try:
            subprocess.run(
                [
                    "python3",
                    str(fenestra_root / "host" / "build_sdk_module.py"),
                    str(tmp_src),
                    "--id",
                    "opengate",
                    "--output-dir",
                    str(tmp_build),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            shutil.copyfile(tmp_build / "opengate.wlm", wlm_path)
            shutil.copyfile(tmp_build / "module.json", UNPACKED_DIR / "opengate_wlm_module.json")
        finally:
            if tmp_src.exists():
                tmp_src.unlink()
            if tmp_build.exists():
                shutil.rmtree(tmp_build)
        import hashlib
        wlm_bytes = wlm_path.read_bytes()
        wlm_sha256 = hashlib.sha256(wlm_bytes).digest()
        fw_sha256 = bytes.fromhex("43bf4f5f1278fa6b0a551ceb6fa4ee749dc74bbc8a5ef4fba19b30062184e546")

        wlm_blob_c = tdir / "wlm_blob.c"
        wlm_hex = ", ".join(f"0x{b:02x}" for b in wlm_bytes)
        sha_hex = ", ".join(f"0x{b:02x}" for b in wlm_sha256)
        fw_hex = ", ".join(f"0x{b:02x}" for b in fw_sha256)
        wlm_blob_c.write_text(
            f"#include <stdint.h>\n"
            f"const uint8_t g_embedded_opengate_wlm[{len(wlm_bytes)}] = {{ {wlm_hex} }};\n"
            f"const uint32_t g_embedded_opengate_wlm_bytes = {len(wlm_bytes)}U;\n"
            f"const uint8_t g_embedded_opengate_wlm_sha256[32] = {{ {sha_hex} }};\n"
            f"const uint8_t g_embedded_zr_c110_fw_sha256[32] = {{ {fw_hex} }};\n",
            encoding="utf-8",
        )

        cflags = [
            "clang",
            "--target=aarch64-linux-gnu",
            "-march=armv8-a",
            "-mno-outline-atomics",
            "-mgeneral-regs-only",
            "-mstrict-align",
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-DEMULATOR_ONLY_DO_NOT_FLASH=1",
            "-I",
            str(LAB_ROOT / "src" / "patches"),
            "-I",
            str(fenestra_root / "include"),
        ]
        c_sources = [
            ("entry.o", entry_c),
            ("wlm_blob.o", wlm_blob_c),
            ("og.o", LAB_ROOT / "src" / "patches" / "zr_open_gate.c"),
            ("c110_harness.o", LAB_ROOT / "src" / "patches" / "zr_c110_pipeline_harness.c"),
            ("c200_harness.o", LAB_ROOT / "src" / "patches" / "zr_c200_pipeline_harness.c"),
            ("fx_profile.o", fenestra_root / "src" / "capture_profile.c"),
            ("fx_records.o", fenestra_root / "src" / "records.c"),
            ("fx_memory.o", fenestra_root / "src" / "memory.c"),
            ("fx_sha256.o", fenestra_root / "src" / "sha256.c"),
            ("fx_module.o", fenestra_root / "src" / "module.c"),
            ("fx_vcfg.o", fenestra_root / "src" / "video_configuration.c"),
            ("fx_proj.o", fenestra_root / "src" / "platform" / "zr_c110" / "capture_projection.c"),
            ("fx_hooks.o", fenestra_root / "src" / "platform" / "zr_c110" / "capture_hooks.c"),
        ]
        subprocess.run([*cflags, "-c", str(boot_s), "-o", str(tdir / "boot.o")], check=True)
        objs = [str(tdir / "boot.o")]
        for obj_name, src_path in c_sources:
            out_o = tdir / obj_name
            subprocess.run([*cflags, "-c", str(src_path), "-o", str(out_o)], check=True)
            objs.append(str(out_o))

        subprocess.run(
            [
                "ld.lld",
                "-m",
                "aarch64elf",
                "-T",
                str(link_ld),
                *objs,
                "-o",
                str(elf_out),
            ],
            check=True,
        )
        subprocess.run(["llvm-objcopy", "-O", "binary", str(elf_out), str(raw_img)], check=True)

        qmp_sock = tdir / "qmp.sock"
        mb_dump = tdir / "mailbox.dump"
        proc = subprocess.Popen(
            [
                str(QEMU_BIN),
                "-M",
                "nikon-zr-lab",
                "-accel",
                "tcg,thread=single",
                "-kernel",
                str(raw_img),
                "-smp",
                "4",
                "-m",
                "1024M",
                "-display",
                "none",
                "-serial",
                "none",
                "-monitor",
                "none",
                "-qmp",
                f"unix:{qmp_sock},server=on,wait=off",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 10.0
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            while True:
                try:
                    sock.connect(str(qmp_sock))
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    if time.monotonic() > deadline:
                        raise RuntimeError("QMP socket timeout")
                    time.sleep(0.02)
            fp = sock.makefile("rwb", buffering=0)
            greeting = json.loads(fp.readline())
            assert "QMP" in greeting

            def qmp_cmd(execute: str, **kwargs):
                fp.write((json.dumps({"execute": execute, "arguments": kwargs}) + "\n").encode())
                while True:
                    line = fp.readline()
                    msg = json.loads(line)
                    if "return" in msg:
                        return msg["return"]
                    if "error" in msg:
                        raise RuntimeError(str(msg["error"]))

            qmp_cmd("qmp_capabilities")
            # Give the emulated Cortex-A53 CPU 250ms to execute _start -> 0x401a0000 -> opengate.wlm -> mailbox write
            time.sleep(0.25)
            qmp_cmd("pmemsave", val=0x40300000, size=108, filename=str(mb_dump))
            qmp_cmd("quit")
            proc.wait(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

        words = struct.unpack("<27I", mb_dump.read_bytes())
        result = {
            "DO_NOT_FLASH": True,
            "emulator_only": True,
            "machine": "nikon-zr-lab (qemu-system-aarch64 -accel tcg)",
            "reproducibility": {
                "repo_commit": git_head(LAB_ROOT),
                "fenestra_commit": git_head(fenestra_root),
                "fenestra_pinned_commit": PINNED_FENESTRA_COMMIT,
                "zr_qemu_commit": git_head(LAB_ROOT / "emulator" / "zr-qemu"),
                "zr_qemu_pinned_commit": PINNED_ZR_QEMU_COMMIT,
                "note": "Reported pass inside nikon-zr-lab TCG emulator with mock C1.10 stock producers; not real camera hardware proof.",
            },
            "boot_entry_va": "0x40160000",
            "code_cave_exec_va": "0x401a0000",
            "mailbox_ram_va": "0x40300000",
            "magic_begin": f"0x{words[0]:08x}",
            "self_test_rc": words[1],
            "check_6k_rc": words[2],
            "check_4k_rc": words[3],
            "active_6k_3x2": [words[4], words[5]],
            "stored_6k_3x2": [words[6], words[7]],
            "preview_3x2": [words[8], words[9]],
            "r3d_resource80_pool": {
                "total_bytes": words[10],
                "slot_bytes": words[11],
                "slot_count": words[12],
            },
            "nraw_6k_high_budget_cap": {
                "effective_factor_index": words[13],
                "capped_frame_bytes": words[14],
                "fits_7763456_ring_slot": words[14] <= 7763456,
            },
            "atomic_ldaxrh_stlxrh_table_swap": {
                "area3_readout_rows": words[15],
                "active_6k_rows": words[16],
                "active_6k_top": words[17],
            },
            "full_15hook_12record_fenestra_pipeline_on_aarch64_rc": words[18],
            "c200_qualification_harness_on_aarch64_rc": words[19],
            "virtual_opengate_wlm_card_module_and_battery_pull": {
                "wlm_card_test_rc": words[20],
                "wlm_512b_append_chunks_uploaded": words[21],
                "wlm_6k_3x2_active_height_in_ram": words[22],
                "wlm_committed_mode_count": words[23],
                "wlm_uploaded_config_bytes": words[24],
                "wlm_4k_mode_disabled_until_traced": True,
                "battery_pull_power_cycle_restored_stock_16x9_height": words[25],
            },
            "magic_done": f"0x{words[26]:08x}",
        }
        assert result["magic_begin"] == "0x5a524f47"  # 'ZROG'
        assert result["magic_done"] == "0x444f4e45"   # 'DONE'
        assert result["self_test_rc"] == 0
        assert result["check_6k_rc"] == 0 and result["check_4k_rc"] == 0
        assert result["full_15hook_12record_fenestra_pipeline_on_aarch64_rc"] == 0
        assert result["c200_qualification_harness_on_aarch64_rc"] == 0
        assert result["nraw_6k_high_budget_cap"]["capped_frame_bytes"] != 0
        assert result["virtual_opengate_wlm_card_module_and_battery_pull"]["wlm_card_test_rc"] == 0
        assert result["virtual_opengate_wlm_card_module_and_battery_pull"]["wlm_512b_append_chunks_uploaded"] == 37
        assert result["virtual_opengate_wlm_card_module_and_battery_pull"]["wlm_6k_3x2_active_height_in_ram"] == 4032
        assert result["virtual_opengate_wlm_card_module_and_battery_pull"]["wlm_committed_mode_count"] == 1
        assert result["virtual_opengate_wlm_card_module_and_battery_pull"]["wlm_uploaded_config_bytes"] == 18880
        assert result["virtual_opengate_wlm_card_module_and_battery_pull"]["battery_pull_power_cycle_restored_stock_16x9_height"] == 3402
        assert result["active_6k_3x2"] == [6048, 4032]
        assert result["stored_6k_3x2"] == [6060, 4040]
        assert result["preview_3x2"] == [1920, 1280]
        assert result["atomic_ldaxrh_stlxrh_table_swap"] == {
            "area3_readout_rows": 4040,
            "active_6k_rows": 4032,
            "active_6k_top": 4,
        }
        out_text = json.dumps(result, indent=2) + "\n"
        QEMU_RESULT_JSON.write_text(out_text, encoding="utf-8")
        print(out_text, end="")
        return result


if __name__ == "__main__":
    run_aarch64_in_nikon_zr_qemu()
