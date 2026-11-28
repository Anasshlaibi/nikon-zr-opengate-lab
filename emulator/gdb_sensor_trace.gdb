# ==============================================================================
# Nikon ZR EXPEED 7 Sensor Register Trace Script for QEMU GDB Stub
# STRICTLY EMULATOR ONLY - DO_NOT_FLASH
# ==============================================================================
# Usage:
#   1. Replace 0x80000000 placeholders below with Ghidra-verified addresses from
#      analysis/ghidra/GHIDRA_DIFF_GUIDE.md.
#   2. Start WonderLantern/zr-qemu with `-s -S`.
#   3. Run: gdb-multiarch -x emulator/gdb_sensor_trace.gdb

set pagination off
set confirm off
set architecture aarch64

# Populate from Ghidra before attaching:
set $SENSOR_WRITE_REG_ADDR = 0x00000000
set $MODE_SWITCH_ADDR      = 0x00000000

target remote 127.0.0.1:1234

set logging file emulator/logs/sensor_init_trace.log
set logging overwrite on
set logging enabled on

if $SENSOR_WRITE_REG_ADDR != 0x00000000
    break *$SENSOR_WRITE_REG_ADDR
    commands
        silent
        printf "SENSOR_WRITE reg=0x%04lx val=0x%04lx lr=0x%016lx\n", $x0, $x1, $x30
        continue
    end
else
    printf "[WARN] $SENSOR_WRITE_REG_ADDR is unset (0x0). Set from Ghidra before tracing.\n"
end

if $MODE_SWITCH_ADDR != 0x00000000
    break *$MODE_SWITCH_ADDR
    commands
        silent
        printf "MODE_SWITCH mode_id=0x%lx width=%lu height=%lu\n", $x0, $x1, $x2
        continue
    end
end

printf "[READY] Attached to zr-qemu GDB stub (DO_NOT_FLASH).\n"
