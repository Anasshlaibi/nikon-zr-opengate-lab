/*
 * Nikon ZR (C 2.00) 3:2 Full-Sensor Open-Gate Research Specification
 * STRICTLY EMULATOR ONLY - DO_NOT_FLASH
 *
 * Compile-time safety guard: this header refuses to compile unless
 * EMULATOR_ONLY_DO_NOT_FLASH is explicitly defined by the emulator harness.
 */

#ifndef ZR_OPENGATE_3X2_SPEC_H
#define ZR_OPENGATE_3X2_SPEC_H

#ifndef EMULATOR_ONLY_DO_NOT_FLASH
#error "DO_NOT_FLASH: Build aborted. Define EMULATOR_ONLY_DO_NOT_FLASH=1 for QEMU-only research builds."
#endif

#include <stdint.h>

/* 24.5MP Partially-Stacked FX CMOS Sensor Geometry (shared lineage with Z6III) */
#define ZR_SENSOR_ACTIVE_W      6048U   /* 0x17A0: Full active horizontal pixels (z63patch native 6K 3:2) */
#define ZR_SENSOR_ACTIVE_H      4032U   /* 0x0FC0: Full active vertical pixels (z63patch native 6K 3:2) */
#define ZR_SENSOR_CODED_W       6060U   /* 0x17AC: z63patch 6K 3:2 coded width (NCTG crop uses 6064) */
#define ZR_SENSOR_CODED_H       4040U   /* 0x0FC8: z63patch 6K 3:2 coded / area-3 readout rows */
#define ZR_READOUT_ROWS_16X9    3432U   /* 0x0D68: Stock 16:9 area-3 RAW stream & readout rows */
#define ZR_ACTIVE_TOP_16X9        14U   /* Stock 6K 16:9 active top margin */
#define ZR_ACTIVE_TOP_3X2          4U   /* z63patch 6K 3:2 active top margin */

#define ZR_OPENGATE_NORM_W      6000U   /* 0x1770: Normalized 3:2 Open Gate width */
#define ZR_OPENGATE_NORM_H      4000U   /* 0x0FA0: Normalized 3:2 Open Gate height */

#define ZR_CROP_16X9_W          6048U   /* 0x17A0: Stock 6K 16:9 N-RAW / R3D NE width */
#define ZR_CROP_16X9_H          3402U   /* 0x0D4A: Stock 6K 16:9 N-RAW / R3D NE height */
#define ZR_CROP_16X9_NORM_W     6000U   /* 0x1770: Stock 6K 16:9 normalized width */
#define ZR_CROP_16X9_NORM_H     3376U   /* 0x0D30: Stock 6K 16:9 normalized height */

#define ZR_4K_OPENGATE_W        4032U   /* 0x0FC0: 4K 3:2 oversampled active width (z63patch) */
#define ZR_4K_OPENGATE_H        2688U   /* 0x0A80: 4K 3:2 oversampled active height (z63patch) */
#define ZR_4K_CODED_W           4040U   /* 0x0FC8: 4K 3:2 coded width (z63patch) */
#define ZR_4K_CODED_H           2692U   /* 0x0A84: 4K 3:2 coded height (z63patch) */

/* N-RAW ring-buffer slot constraint (verified from z63patch open_gate.h) */
#define ZR_Z63_RING_SLOT_BYTES  7763456U
#define ZR_NRAW_HIGH_30_FACTOR  30U     /* 3.0 bpp: 9,180,900 B at 6060x4040 (exceeds ring slot) */
#define ZR_NRAW_OG_HIGH_FACTOR  25U     /* 2.5 bpp (idx 8): 7,650,816 B at 6060x4040 (fits slot) */

/* Nikon ZR R3D NE (codec 7) resource 80 RAW pool & code cave (verified from Fenestra C1.10) */
#define ZR_ROM_LOAD_BASE                0x40160000ULL
#define ZR_CODE_CAVE_BASE               0x401A0000ULL
#define ZR_CODE_CAVE_BYTES              0x00020000U
#define ZR_R3D_NE_NATIVE_CODEC          7U
#define ZR_NRAW_NATIVE_CODEC            6U
#define ZR_R3D_RESOURCE80_TOTAL_BYTES   1086873600ULL /* 120 slots x 9,057,280 B */
#define ZR_R3D_RESOURCE80_SLOT_BYTES    9057280U      /* 512-byte aligned (17,690 * 512) */
#define ZR_R3D_RESOURCE80_SLOT_COUNT    120U
#define ZR_R3D_PREVIEW_3X2_W            1920U         /* 3:2 aspect live-view preview (1920x1280) */
#define ZR_R3D_PREVIEW_3X2_H            1280U

/* Fenestra C1.10 12 capture record projection IDs */
enum {
    ZR_FX_C110_SOURCE             = 1,  /* 48 bytes */
    ZR_FX_C110_GEOMETRY           = 2,  /* 108 bytes */
    ZR_FX_C110_CPC_SIZE           = 3,  /* 4 bytes */
    ZR_FX_C110_RAW_SOURCE_SIZE    = 4,  /* 4 bytes */
    ZR_FX_C110_RAW_STORED_SIZE    = 5,  /* 4 bytes */
    ZR_FX_C110_ACTIVE_AREA        = 6,  /* 16 bytes */
    ZR_FX_C110_NRMT_HEIGHT        = 7,  /* 5 bytes */
    ZR_FX_C110_R3D_RECORD         = 8,  /* 24 bytes */
    ZR_FX_C110_PREVIEW_PROFILE    = 9,  /* 376 bytes */
    ZR_FX_C110_PREVIEW_DIMENSIONS = 10, /* 56 bytes */
    ZR_FX_C110_PICTURE_SIZE       = 11, /* 4 bytes */
    ZR_FX_C110_NCTG_HEIGHT        = 12  /* 2 bytes */
};

typedef struct { uint32_t width, height; } zr_fx_capture_size_t;
typedef struct { uint32_t x, y, width, height; } zr_fx_capture_rect_t;

/* Exact binary match to Fenestra include/fenestra_capture.h::FxCaptureProfile (144 bytes) */
typedef struct {
    uint32_t abi, bytes, mode_id, codec;
    zr_fx_capture_size_t source, stored;
    zr_fx_capture_rect_t active_source, active_stored;
    uint32_t receiver_x, receiver_y, fps_num, fps_den;
    uint32_t cpc_pitch, cpc_frame_bytes;
    uint32_t raw_unit_bytes, raw_count;
    uint64_t raw_total_bytes, raw_region_capacity, file_bytes_per_second;
    zr_fx_capture_size_t preview;
    zr_fx_capture_rect_t preview_source;
    uint32_t sensor_mode, sensor_profile, flags, reserved;
} zr_fx_capture_profile_t;

typedef struct {
    uint64_t base;
    uint32_t total;
    uint32_t reserved;
    uint32_t unit;
    uint32_t count;
} zr_r3d_resource80_child_t;

/* Codec tile/wavelet alignment checks */
#define ZR_IS_ALIGNED(val, align) (((val) % (align)) == 0U)

#if !ZR_IS_ALIGNED(ZR_SENSOR_ACTIVE_W, 32U) || !ZR_IS_ALIGNED(ZR_SENSOR_ACTIVE_H, 32U)
#error "6048x4032 must remain 32-pixel aligned for TicoRAW / wavelet codecs"
#endif

#if !ZR_IS_ALIGNED(ZR_OPENGATE_NORM_W, 16U) || !ZR_IS_ALIGNED(ZR_OPENGATE_NORM_H, 16U)
#error "6000x4000 must remain 16-pixel aligned"
#endif

/* Placeholder hook descriptor populated during Ghidra diffing (Z6III C2.01 -> ZR C2.00) */
typedef struct {
    uint64_t rtos_load_base;
    uint64_t sensor_write_reg_fn;
    uint64_t sensor_mode_table_ptr;
    uint64_t plan_fn;                   /* z63patch 10a: plan post-fix */
    uint64_t dims_query_fn;             /* z63patch 10a: dims query post-fix */
    uint64_t size_fn;                   /* z63patch 10a: size block-tail sites */
    uint64_t dma_raw_pool_alloc_fn;
    uint64_t nraw_budget_fn;            /* z63patch 10a: 2.5 bpp cap at 6K open gate */
    uint64_t nraw_header_builder_fn;    /* z63patch 10b: NRMT / IFD 0x45 builder */
    uint64_t nctg_table_ptr;            /* z63patch 10b: NCTG descriptor table */
    uint64_t r3d_ne_dim_validator_fn;   /* Nikon ZR specific R3D NE validator */
    uint64_t movie_menu_table_ptr;      /* z63patch ENT: Frame size/rate entries */
    uint32_t emulator_only_magic;       /* Must be 0x454D5521 ('EMU!') */
} zr_opengate_hooks_t;

typedef struct {
    uint64_t address;
    uint16_t stock_val;
    uint16_t open_val;
    uint8_t  applies_to_6k;
    uint8_t  applies_to_4k;
    uint16_t reserved;
} zr_og_sync_entry_t;

#define ZR_EMULATOR_ONLY_MAGIC 0x454D5521U

typedef struct {
    uint16_t width;
    uint16_t height;
    uint16_t active_x_start;
    uint16_t active_y_start;
    uint16_t vmax;
    uint16_t hmax;
    uint8_t  bit_depth;
    uint8_t  is_open_gate_3x2;
    uint16_t reserved;
} zr_sensor_mode_entry_t;

#endif /* ZR_OPENGATE_3X2_SPEC_H */
