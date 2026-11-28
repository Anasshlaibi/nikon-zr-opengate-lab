# `src/patches/` — Emulator-Only Patch Specifications (`DO_NOT_FLASH`)

This directory stores C geometry specifications, Ghidra-derived symbol maps, and QEMU-only patch definitions modeled after `RdWing/z63patch` and `XinmiaoZhao/NikonFirmwarePatch`.

## Rules
1. Every C/assembly patch MUST enforce `#ifndef EMULATOR_ONLY_DO_NOT_FLASH` compile-time guards.
2. **No flashable `.bin` generation:** Do not add scripts that repackage or sign `.bin` files for physical camera SD/CFexpress flashing.
3. Keep `6048x4032` (32-px aligned native full active area, matching `z63patch`) and `6000x4000` (16-px aligned normalized 3:2 crop) clearly distinguished when testing N-RAW (`TicoRAW`) vs `R3D NE` encoders inside QEMU.
