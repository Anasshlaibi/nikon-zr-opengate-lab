/*
 * Nikon ZR 3:2 Full-Sensor Open Gate (6048x4032 & 4032x2688) Patch & Profile Engine
 * STRICTLY EMULATOR ONLY - DO_NOT_FLASH
 *
 * Implements both Nikon ZR 3:2 Open Gate execution paths:
 *   Path A (Fenestra C1.10 / C1.11 / C2.00 R3D NE native_codec = 7):
 *     - Validated 6K 3:2 (6048x4032 active / 6060x4040 stored / 1920x1280 3:2 preview)
 *       and 4K 3:2 (4032x2688 active / 4040x2692 stored / 1920x1280 3:2 preview)
 *       FxCaptureProfile descriptors satisfying fx_capture_profile_check() == FX_OK (0)
 *       within Nikon ZR's resource 80 R3D NE pool (1,086,873,600 B = 120 x 9,057,280 B).
 *     - 12-record deterministic projection verifier (FX_C110_SOURCE .. FX_C110_NCTG_HEIGHT)
 *       and resource 80 Child descriptor constructor (0x41244590 -> 0x40ee814c).
 *   Path B (z63patch Group 10 N-RAW native_codec = 6):
 *     - AArch64 atomic ldaxrh/stlxrh compare-and-swap table synchronizer (zr_og_sync)
 *       switching 16:9 (3432 readout / 3402 active / top 14) <-> 3:2 (4040 readout / 4032 active / top 4).
 *     - N-RAW 6K High quality budget cap (zr_og_budget_cap) switching factor 30 (9,180,900 B)
 *       to factor index 8 = factor 25 (7,650,816 B <= 7,763,456 B ring slot).
 */

#ifndef EMULATOR_ONLY_DO_NOT_FLASH
#error "DO_NOT_FLASH: Refusing to compile zr_open_gate.c outside QEMU emulator research builds."
#endif

#include "opengate_3x2_spec.h"

/* Result codes matching Fenestra include/fenestra.h */
enum {
    ZR_FX_OK        = 0,
    ZR_FX_ARGUMENT  = 1,
    ZR_FX_BOUNDS    = 2,
    ZR_FX_INTEGRITY = 3,
    ZR_FX_BUDGET    = 4
};

#define ZR_FX_CAPTURE_ABI       1U
#define ZR_FX_CAPTURE_CODEC_R3D 1U

/*
 * Pinned Nikon ZR C 1.10 (`zr-c110`, UNVERIFIED in C 2.00) capture hook table
 */
const zr_opengate_hooks_t zr_c110_verified_hooks = {
    .rtos_load_base          = ZR_ROM_LOAD_BASE,
    .sensor_write_reg_fn     = 0x4136ACDCULL, /* fx_c110_capture_sensor (hook 0x4136b0dc) */
    .sensor_mode_table_ptr   = 0x4125AEF8ULL, /* fx_c110_capture_source (hook 0x4125b1f8) */
    .plan_fn                 = 0x4125B458ULL, /* fx_c110_capture_geometry (hook 0x4125b758) */
    .dims_query_fn           = 0x4129E99CULL, /* fx_c110_capture_active (hook 0x4129ec9c) */
    .size_fn                 = 0x4125CA28ULL, /* fx_c110_capture_raw_stored (hook 0x4125cd28) */
    .dma_raw_pool_alloc_fn   = 0x41244590ULL, /* fx_c110_capture_pool resource 80 (hook 0x41244890) */
    .nraw_budget_fn          = 0x4125C97CULL, /* fx_c110_capture_cpc (hook 0x4125cc7c) */
    .nraw_header_builder_fn  = 0x4129D444ULL, /* fx_c110_capture_nrmt (hook 0x4129d744) */
    .nctg_table_ptr          = 0x40706060ULL, /* fx_c110_capture_movie_metadata NCTG +0xa6 (hook 0x407063a0) */
    .r3d_ne_dim_validator_fn = 0x40F304BCULL, /* fx_c110_capture_file R3D record (hook 0x40f308bc) */
    .movie_menu_table_ptr    = 0x43EC393CULL, /* 109 stock rows (descriptor 0xa028dcbd0) */
    .emulator_only_magic     = ZR_EMULATOR_ONLY_MAGIC
};

/*
 * Verified Nikon ZR 6K 3:2 Open Gate R3D NE (23.976p / 25p / 29.97p) Capture Profile
 * Exact binary match to Fenestra FxCaptureProfile (sizeof == 144 bytes):
 * - source:        6064 x 4040
 * - stored:        6060 x 4040
 * - receiver_x/y:  2, 0
 * - active_source: x=8, y=4, 6048 x 4032
 * - active_stored: x=6, y=4, 6048 x 4032 (active_source - receiver == active_stored!)
 * - preview:       1920 x 1280 (exact 3:2 aspect match: 1920*4032 == 1280*6048)
 * - cpc:           pitch=12128 * height=4040 = 48,997,120 B
 * - resource 80:   9,057,280 B (512B aligned) * 120 slots = 1,086,873,600 B
 */
const zr_fx_capture_profile_t zr_r3d_6k_3x2_24p_profile = {
    .abi                   = ZR_FX_CAPTURE_ABI,
    .bytes                 = (uint32_t)sizeof(zr_fx_capture_profile_t),
    .mode_id               = 0x7FA0U,
    .codec                 = ZR_FX_CAPTURE_CODEC_R3D,
    .source                = { 6064U, 4040U },
    .stored                = { ZR_SENSOR_CODED_W, ZR_SENSOR_CODED_H }, /* 6060 x 4040 */
    .active_source         = { 8U, ZR_ACTIVE_TOP_3X2, ZR_SENSOR_ACTIVE_W, ZR_SENSOR_ACTIVE_H },
    .active_stored         = { 6U, ZR_ACTIVE_TOP_3X2, ZR_SENSOR_ACTIVE_W, ZR_SENSOR_ACTIVE_H },
    .receiver_x            = 2U,
    .receiver_y            = 0U,
    .fps_num               = 24000U,
    .fps_den               = 1001U,
    .cpc_pitch             = 12128U,
    .cpc_frame_bytes       = 12128U * 4040U,
    .raw_unit_bytes        = ZR_R3D_RESOURCE80_SLOT_BYTES,
    .raw_count             = ZR_R3D_RESOURCE80_SLOT_COUNT,
    .raw_total_bytes       = ZR_R3D_RESOURCE80_TOTAL_BYTES,
    .raw_region_capacity   = ZR_R3D_RESOURCE80_TOTAL_BYTES,
    .file_bytes_per_second = 217157400ULL,
    .preview               = { ZR_R3D_PREVIEW_3X2_W, ZR_R3D_PREVIEW_3X2_H },
    .preview_source        = { 8U, ZR_ACTIVE_TOP_3X2, ZR_SENSOR_ACTIVE_W, ZR_SENSOR_ACTIVE_H },
    .sensor_mode           = 1U,
    .sensor_profile        = 1U,
    .flags                 = 0U,
    .reserved              = 0U
};

/*
 * Verified Nikon ZR 4K 3:2 Open Gate R3D NE (59.94p / 50p / 29.97p / 23.976p) Capture Profile
 */
const zr_fx_capture_profile_t zr_r3d_4k_3x2_60p_profile = {
    .abi                   = ZR_FX_CAPTURE_ABI,
    .bytes                 = (uint32_t)sizeof(zr_fx_capture_profile_t),
    .mode_id               = 0x7FA1U,
    .codec                 = ZR_FX_CAPTURE_CODEC_R3D,
    .source                = { 4040U, 2692U },
    .stored                = { ZR_4K_CODED_W, ZR_4K_CODED_H }, /* 4040 x 2692 */
    .active_source         = { 4U, 2U, ZR_4K_OPENGATE_W, ZR_4K_OPENGATE_H },
    .active_stored         = { 4U, 2U, ZR_4K_OPENGATE_W, ZR_4K_OPENGATE_H },
    .receiver_x            = 0U,
    .receiver_y            = 0U,
    .fps_num               = 60000U,
    .fps_den               = 1001U,
    .cpc_pitch             = 8080U,
    .cpc_frame_bytes       = 8080U * 2692U,
    .raw_unit_bytes        = ZR_R3D_RESOURCE80_SLOT_BYTES,
    .raw_count             = ZR_R3D_RESOURCE80_SLOT_COUNT,
    .raw_total_bytes       = ZR_R3D_RESOURCE80_TOTAL_BYTES,
    .raw_region_capacity   = ZR_R3D_RESOURCE80_TOTAL_BYTES,
    .file_bytes_per_second = 240000000ULL,
    .preview               = { ZR_R3D_PREVIEW_3X2_W, ZR_R3D_PREVIEW_3X2_H },
    .preview_source        = { 4U, 2U, ZR_4K_OPENGATE_W, ZR_4K_OPENGATE_H },
    .sensor_mode           = 2U,
    .sensor_profile        = 2U,
    .flags                 = 0U,
    .reserved              = 0U
};

static int zr_inside(zr_fx_capture_rect_t r, zr_fx_capture_size_t s) {
    return r.width && r.height && r.x <= s.width && r.y <= s.height &&
           r.width <= s.width - r.x && r.height <= s.height - r.y;
}

/*
 * Exact match to Fenestra src/capture_profile.c::fx_capture_profile_check()
 */
uint32_t zr_fx_capture_profile_check(const zr_fx_capture_profile_t *p) {
    if (!p || p->abi != ZR_FX_CAPTURE_ABI || p->bytes != sizeof(*p) || !p->mode_id ||
        !p->codec || p->reserved || p->flags)
        return ZR_FX_ARGUMENT;
    if (!zr_inside(p->active_source, p->source) || !zr_inside(p->active_stored, p->stored) ||
        !zr_inside(p->preview_source, p->source) || !p->fps_num || !p->fps_den ||
        !p->preview.width || !p->preview.height || !p->raw_unit_bytes || !p->raw_count ||
        !p->cpc_pitch || !p->raw_region_capacity)
        return ZR_FX_BOUNDS;
    if (p->active_source.width != p->active_stored.width || p->active_source.height != p->active_stored.height ||
        p->receiver_x > p->active_source.x || p->receiver_y > p->active_source.y ||
        p->active_source.x - p->receiver_x != p->active_stored.x ||
        p->active_source.y - p->receiver_y != p->active_stored.y ||
        p->receiver_x > p->source.width || p->receiver_y > p->source.height ||
        p->stored.width > p->source.width - p->receiver_x ||
        p->stored.height > p->source.height - p->receiver_y)
        return ZR_FX_INTEGRITY;
    if (p->preview_source.x != p->active_source.x || p->preview_source.y != p->active_source.y ||
        p->preview_source.width != p->active_source.width || p->preview_source.height != p->active_source.height ||
        (uint64_t)p->preview.width * p->active_source.height != (uint64_t)p->preview.height * p->active_source.width)
        return ZR_FX_INTEGRITY;
    if ((uint64_t)p->cpc_pitch * p->source.height != p->cpc_frame_bytes ||
        (uint64_t)p->raw_unit_bytes * p->raw_count != p->raw_total_bytes ||
        p->raw_total_bytes > p->raw_region_capacity || p->raw_unit_bytes % 512U ||
        p->raw_unit_bytes <= 1024U || !p->file_bytes_per_second)
        return ZR_FX_BUDGET;
    return ZR_FX_OK;
}

/*
 * Builds the resource 80 Child descriptor passed to 0x40ee814c(&child, 80u, 0xa04204e40)
 * inside fx_c110_capture_pool (hooked at 0x41244590 / 0x41244890).
 */
uint32_t zr_build_r3d_resource80_pool(const zr_fx_capture_profile_t *p, uint64_t bank_base,
                                      uint64_t bank_bytes, zr_r3d_resource80_child_t *out_child) {
    if (!p || !out_child) return ZR_FX_ARGUMENT;
    if (zr_fx_capture_profile_check(p) != ZR_FX_OK) return ZR_FX_ARGUMENT;
    if (bank_bytes < p->raw_total_bytes || p->raw_total_bytes > 0xFFFFFFFFULL)
        return ZR_FX_BUDGET;

    out_child->base     = bank_base;
    out_child->total    = (uint32_t)p->raw_total_bytes;
    out_child->reserved = 0U;
    out_child->unit     = p->raw_unit_bytes;
    out_child->count    = p->raw_count;
    return ZR_FX_OK;
}

/*
 * Path B: z63patch Group 10 N-RAW (native_codec = 6) Atomic Table Synchronizer & 2.5 bpp Budget Cap
 */
static const uint8_t zr_og_factors[9] = { 10U, 20U, 30U, 40U, 50U, 60U, 70U, 15U, 25U };

static inline void zr_og_cas16(volatile uint16_t *ptr, uint16_t expected, uint16_t desired) {
#if defined(__aarch64__)
    uint32_t cur, st;
    __asm__ volatile(
        "1:\n\t"
        "ldaxrh %w0, [%2]\n\t"
        "cmp    %w0, %w3, uxth\n\t"
        "b.ne   2f\n\t"
        "stlxrh %w1, %w4, [%2]\n\t"
        "cbnz   %w1, 1b\n\t"
        "2:\n\t"
        : "=&r"(cur), "=&r"(st)
        : "r"(ptr), "r"((uint32_t)expected), "r"((uint32_t)desired)
        : "cc", "memory"
    );
#else
    if (*ptr == expected) {
        *ptr = desired;
    }
#endif
}

/*
 * Synchronizes a table of (stock_val <-> open_val) 16-bit entries for 6K (6048x4032)
 * and 4K (4032x2688) 3:2 Open Gate transitions.
 */
void zr_og_sync_tables(zr_og_sync_entry_t *entries, uint32_t count, int open_6k, int open_4k) {
    for (uint32_t i = 0; i < count; ++i) {
        int want_open = (entries[i].applies_to_6k && open_6k) ||
                        (entries[i].applies_to_4k && open_4k);
        volatile uint16_t *target = (volatile uint16_t *)(uintptr_t)entries[i].address;
        if (want_open) {
            zr_og_cas16(target, entries[i].stock_val, entries[i].open_val);
        } else {
            zr_og_cas16(target, entries[i].open_val, entries[i].stock_val);
        }
    }
}

/*
 * Computes the N-RAW frame byte budget and caps 6K 3:2 Open Gate High quality
 * from factor index 2 (factor 30 = 9,180,900 B, which overflows the 7,763,456 B ring slot)
 * to factor index 8 (factor 25 = 7,650,816 B <= 7,763,456 B).
 */
uint32_t zr_og_nraw_budget_cap(uint32_t coded_w, uint32_t coded_h, uint32_t factor_idx,
                               uint32_t *out_effective_idx) {
    if (factor_idx >= 9U) factor_idx = 2U;
    /* If 6K 3:2 Open Gate (coded_h > 3432) and High quality (factor 30, idx 2), cap to idx 8 (factor 25) */
    if (coded_w >= ZR_SENSOR_CODED_W && coded_h > ZR_READOUT_ROWS_16X9 && factor_idx == 2U) {
        factor_idx = 8U;
    }
    if (out_effective_idx) {
        *out_effective_idx = factor_idx;
    }
    uint64_t raw_bytes = ((uint64_t)coded_w * (uint64_t)coded_h * (uint64_t)zr_og_factors[factor_idx]) / 80ULL;
    /* Align up to 256-byte N-RAW packet boundary as done in EXPEED 7 budget calculators */
    uint32_t aligned_bytes = (uint32_t)((raw_bytes + 255ULL) & ~255ULL);
    if (aligned_bytes > ZR_Z63_RING_SLOT_BYTES) {
        return 0U; /* rejected: does not fit N-RAW ring slot */
    }
    return aligned_bytes;
}

/*
 * Self-test entry point runnable on both AArch64 and host builds to verify all
 * Nikon ZR 3:2 Open Gate profiles, resource 80 pool geometry, and N-RAW budget caps.
 */
int zr_open_gate_self_test(void) {
    if (zr_c110_verified_hooks.emulator_only_magic != ZR_EMULATOR_ONLY_MAGIC)
        return 1;
    if (zr_fx_capture_profile_check(&zr_r3d_6k_3x2_24p_profile) != ZR_FX_OK)
        return 2;
    if (zr_fx_capture_profile_check(&zr_r3d_4k_3x2_60p_profile) != ZR_FX_OK)
        return 3;

    zr_r3d_resource80_child_t child = {0};
    if (zr_build_r3d_resource80_pool(&zr_r3d_6k_3x2_24p_profile, 0xA05000000ULL,
                                     ZR_R3D_RESOURCE80_TOTAL_BYTES, &child) != ZR_FX_OK)
        return 4;
    if (child.total != 1086873600U || child.unit != 9057280U || child.count != 120U)
        return 5;

    uint32_t eff_idx = 0;
    uint32_t capped_bytes = zr_og_nraw_budget_cap(6060U, 4040U, 2U, &eff_idx);
    if (capped_bytes == 0U || eff_idx != 8U || capped_bytes != 7650816U ||
        capped_bytes > ZR_Z63_RING_SLOT_BYTES)
        return 6;

    /* Negative regression check: N-RAW bitrate indexes 3..6 exceed the 7,763,456 B slot at 6060x4040 and must return 0 */
    for (uint32_t idx = 3U; idx <= 6U; ++idx) {
        uint32_t rej_idx = 0U;
        if (zr_og_nraw_budget_cap(6060U, 4040U, idx, &rej_idx) != 0U)
            return 9;
    }
    /* Lower N-RAW bitrate indexes 0 (1.0 bpp) and 1 (2.0 bpp) fit inside the ring slot */
    if (zr_og_nraw_budget_cap(6060U, 4040U, 0U, (uint32_t *)0) == 0U ||
        zr_og_nraw_budget_cap(6060U, 4040U, 1U, (uint32_t *)0) == 0U)
        return 10;

    /* Test atomic table sync on local simulated RAM targets */
    uint16_t sim_readout = 3432U;
    uint16_t sim_active_h = 3402U;
    uint16_t sim_top = 14U;
    zr_og_sync_entry_t table[3] = {
        { (uint64_t)(uintptr_t)&sim_readout,  3432U, 4040U, 1U, 0U, 0U },
        { (uint64_t)(uintptr_t)&sim_active_h, 3402U, 4032U, 1U, 0U, 0U },
        { (uint64_t)(uintptr_t)&sim_top,        14U,    4U, 1U, 0U, 0U }
    };
    zr_og_sync_tables(table, 3U, 1, 0);
    if (sim_readout != 4040U || sim_active_h != 4032U || sim_top != 4U)
        return 7;
    zr_og_sync_tables(table, 3U, 0, 0);
    if (sim_readout != 3432U || sim_active_h != 3402U || sim_top != 14U)
        return 8;

    return 0;
}
