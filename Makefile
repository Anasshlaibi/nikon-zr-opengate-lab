# ==============================================================================
# Nikon ZR 3:2 Open-Gate Research Workspace
# STRICTLY EMULATOR ONLY - DO_NOT_FLASH
# ==============================================================================
# Do NOT mix Atomos Ninja V / U-Boot / ASFW scripts into this EXPEED 7 project.

EMULATOR_ONLY := 1
DO_NOT_FLASH  := 1

PYTHON        ?= python3
FIRMWARE_BIN  ?= firmware/original/ZR__0200.bin
OLD_BIN       ?= firmware/original/ZR__0111.bin
DECRYPTED_BIN ?= firmware/unpacked/ZR__0200.dec
RTOS_BIN      ?= firmware/unpacked/expeed7_rtos.bin
MANIFEST      ?= firmware/original/MANIFEST.json

.PHONY: help check-safety self-test inspect diff-versions unpack scan-tables qemu-dry-run flash

help:
	@echo "Nikon ZR 3:2 Open-Gate Lab (EMULATOR_ONLY=$(EMULATOR_ONLY), DO_NOT_FLASH=$(DO_NOT_FLASH))"
	@echo ""
	@echo "Targets:"
	@echo "  make check-safety   Verify DO_NOT_FLASH markers and platform isolation"
	@echo "  make self-test      Run synthetic container & scanner self-tests"
	@echo "  make inspect        Verify FIRMWARE_BIN size, SHA-256, and entropy map"
	@echo "  make diff-versions  Compare FIRMWARE_BIN against OLD_BIN (read-only)"
	@echo "  make unpack         Unpack DECRYPTED_BIN into firmware/unpacked/ (DO_NOT_FLASH)"
	@echo "  make scan-tables    Scan RTOS_BIN for 3:2 / 16:9 dimension tables"
	@echo "  make qemu-dry-run   Validate QEMU harness paths & print launch command"
	@echo "  make flash          BLOCKED - Always aborts with DO_NOT_FLASH error"

check-safety:
	$(PYTHON) tools/verify_safety.py

self-test: check-safety
	$(PYTHON) tools/inspect_zr_firmware.py --self-test
	$(PYTHON) analysis/ghidra/find_sensor_tables.py --self-test
	$(PYTHON) emulator/run_zr_qemu.py --dry-run

inspect: check-safety
	$(PYTHON) tools/inspect_zr_firmware.py --input "$(FIRMWARE_BIN)" --manifest "$(MANIFEST)" --check

diff-versions: check-safety
	$(PYTHON) tools/inspect_zr_firmware.py --input "$(FIRMWARE_BIN)" --compare "$(OLD_BIN)" --check

unpack: check-safety
	@test -f "$(DECRYPTED_BIN)" || (echo "ERROR: Provide decrypted EXPEED7 image at DECRYPTED_BIN=$(DECRYPTED_BIN) (BYOK)." && exit 1)
	$(PYTHON) tools/inspect_zr_firmware.py --input "$(DECRYPTED_BIN)" --unpack --out-dir firmware/unpacked

scan-tables: check-safety
	@test -f "$(RTOS_BIN)" || (echo "ERROR: Unpacked RTOS binary not found at RTOS_BIN=$(RTOS_BIN)." && exit 1)
	$(PYTHON) analysis/ghidra/find_sensor_tables.py --input "$(RTOS_BIN)" --out analysis/ghidra/sensor_table_candidates.json

qemu-dry-run: check-safety
	$(PYTHON) emulator/run_zr_qemu.py --dry-run

flash:
	@echo "=================================================================="
	@echo "ABORTED: DO_NOT_FLASH IS ENFORCED."
	@echo "This workspace is strictly for QEMU/Ghidra research."
	@echo "Flashing unverified firmware to a physical Nikon ZR is disabled."
	@echo "=================================================================="
	@exit 1
