#!/usr/bin/env python3
"""Workspace safety and platform-isolation guardrail for nikon-zr-opengate-lab.

EMULATOR_ONLY / DO_NOT_FLASH enforcement:
1. Confirms DO_NOT_FLASH safeguards exist across core build/doc/emulator/patch files.
2. Enforces strict platform isolation from Atomos Ninja V / U-Boot / ASFW toolchains.
3. Rejects flashable output artifacts or flashing scripts inside the workspace.
"""

from __future__ import annotations

import pathlib
import sys

LAB_ROOT = pathlib.Path(__file__).resolve().parent.parent

REQUIRED_DO_NOT_FLASH_FILES = [
    "README.md",
    "Makefile",
    "src/patches/opengate_3x2_spec.h",
    "emulator/run_zr_qemu.py",
    "firmware/original/MANIFEST.json",
]

# Forbidden cross-platform tokens in executable/build/source files
FORBIDDEN_CROSS_PLATFORM_TOKENS = [
    "ninga-v-update",
    "atomnjv",
    "verdanove-ninja-lab",
    "asfw",
    "u-boot",
    "uboot",
    "boot.scr",
    "mkimage",
    "vraw_daemon",
]

# Forbidden flashable/signing artifacts in workspace
FORBIDDEN_FLASH_FILENAMES = {
    "flash.sh",
    "flash.bat",
    "flash.ps1",
    "update_camera.sh",
    "repack_flashable.py",
}

SCAN_EXTENSIONS = {".py", ".sh", ".ps1", ".c", ".h", ".gdb", ".json"}
EXACT_SCAN_NAMES = {"Makefile"}


def check_do_not_flash_markers() -> list[str]:
    errors: list[str] = []
    for rel in REQUIRED_DO_NOT_FLASH_FILES:
        p = LAB_ROOT / rel
        if not p.exists():
            errors.append(f"Missing required safety-guarded file: {rel}")
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        if "DO_NOT_FLASH" not in text:
            errors.append(f"Missing DO_NOT_FLASH marker in: {rel}")
    return errors


def check_platform_isolation() -> list[str]:
    errors: list[str] = []
    for path in LAB_ROOT.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(LAB_ROOT).as_posix()
        # Exclude this guardrail script itself and external upstream clones
        if (
            rel == "tools/verify_safety.py"
            or rel.startswith("emulator/zr-qemu/")
            or rel.startswith("references/")
        ):
            continue
        if path.name in FORBIDDEN_FLASH_FILENAMES:
            errors.append(f"Forbidden flash script detected: {rel}")

        if path.suffix in {".bin"} and path.parent.name != "original":
            errors.append(f"Forbidden .bin output artifact outside firmware/original: {rel}")

        if path.suffix.lower() in SCAN_EXTENSIONS or path.name in EXACT_SCAN_NAMES:
            text = path.read_text(encoding="utf-8", errors="replace")
            for lineno, line in enumerate(text.splitlines(), start=1):
                lowered = line.lower()
                # Allow explicit negative/policy comments like "Do not mix ... U-Boot/ASFW"
                if "do not mix" in lowered or "never" in lowered or "forbidden" in lowered:
                    continue
                for token in FORBIDDEN_CROSS_PLATFORM_TOKENS:
                    if token in lowered:
                        errors.append(
                            f"Cross-platform contamination ({token}) at {rel}:{lineno}: {line.strip()}"
                        )
    return errors


def main() -> int:
    print("=== Nikon ZR Open-Gate Lab: DO_NOT_FLASH & Isolation Verification ===")
    errors = []
    errors.extend(check_do_not_flash_markers())
    errors.extend(check_platform_isolation())

    if errors:
        print("SAFETY CHECK FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  [FAIL] {err}", file=sys.stderr)
        return 1

    print("[PASS] DO_NOT_FLASH markers verified across all required files.")
    print("[PASS] Zero Atomos/Ninja V/U-Boot/ASFW cross-platform contamination.")
    print("[PASS] No flashable firmware binaries or flashing scripts present.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
