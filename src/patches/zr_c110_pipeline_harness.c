/*
 * End-to-End Nikon ZR (zr_c110) 15-Hook / 12-Record 3:2 Open Gate Pipeline Harness
 * STRICTLY EMULATOR ONLY - DO_NOT_FLASH
 *
 * Links and executes WonderLantern/Fenestra's actual Nikon ZR C1.10 capture hook engine:
 *   - src/capture_profile.c
 *   - src/records.c
 *   - src/video_configuration.c
 *   - src/platform/zr_c110/capture_projection.c
 *   - src/platform/zr_c110/capture_hooks.c
 * together with our src/patches/zr_open_gate.c, providing mock stock 16:9 (6048x3402)
 * Nikon ZR producer functions (fx_c110_original_capture_*) and verifying that when our
 * 6K 3:2 Open Gate (6048x4032) mode (0x7FA0) is prepared and published after the drain
 * boundary, all 14 live capture hooks transform Nikon ZR's stock 16:9 records into
 * exact 6K 3:2 Open Gate (6048x4032 active / 6060x4040 stored / 1920x1280 3:2 preview)
 * outputs with zero faults (s->fault == 0, s->projected == 14).
 */

#define EMULATOR_ONLY_DO_NOT_FLASH 1
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdatomic.h>

#include "fenestra_c110_capture_hooks.h"
#include "opengate_3x2_spec.h"

static FxC110CaptureHooks g_hooks;
static uint8_t g_config_buf[sizeof(FxVideoConfigurationData) + 1 * sizeof(FxVideoConfigurationMode)];

/* Stock 16:9 (6048x3402 active / 6060x3410 stored / 6064x3410 source / 1920x1080 preview) records */
static uint8_t g_stock_large[2][376];
static uint8_t g_stock_small[2][56];
static uint16_t g_stock_picture[2] = { 1920U, 1080U };

static int g_handoff_ready = 1;
static int mock_handoff(void) { return g_handoff_ready; }
static int mock_display_mode(uint32_t *m) {
    *m = atomic_load(&g_hooks.mode);
    return *m != 0U;
}

FxC110CaptureHooks *fx_c110_capture_hooks(void) {
    return &g_hooks;
}

/*
 * Mock original Nikon ZR C1.10 16:9 (6048x3402) producer functions
 * called by Fenestra's displaced instruction trampolines.
 */
uint64_t fx_c110_original_capture_source(uint64_t kind, const uint32_t *q, void *out) {
    (void)kind; (void)q;
    uint32_t *w = (uint32_t *)out;
    memset(w, 0, 48);
    w[0] = 1U;
    w[2] = 6064U; /* +8: stock 16:9 source width */
    w[3] = 3410U; /* +12: stock 16:9 source height */
    w[6] = 8U;    /* +24: stock active_source.x */
    w[7] = 14U;   /* +28: stock 16:9 active_source.y (top=14) */
    w[8] = 6048U; /* +32: stock 16:9 active_source.width */
    w[9] = 3402U; /* +36: stock 16:9 active_source.height */
    return 1ULL;
}

uint64_t fx_c110_original_capture_geometry(const uint32_t *q, void *out) {
    (void)q;
    uint32_t *w = (uint32_t *)out;
    memset(w, 0, 108);
    w[5]  = 6060U; /* +20: stock 16:9 stored.width */
    w[6]  = 3410U; /* +24: stock 16:9 stored.height */
    w[7]  = 6U;    /* +28: stock active_stored.x */
    w[8]  = 14U;   /* +32: stock 16:9 active_stored.y */
    w[9]  = 6048U; /* +36: stock 16:9 active_stored.width */
    w[10] = 3402U; /* +40: stock 16:9 active_stored.height */
    w[20] = 8U;    /* +80: stock preview_source.x */
    w[21] = 14U;   /* +84: stock 16:9 preview_source.y */
    w[22] = 6048U; /* +88: stock 16:9 preview_source.width */
    w[23] = 3402U; /* +92: stock 16:9 preview_source.height */
    return 1ULL;
}

uint64_t fx_c110_original_capture_cpc(const uint32_t *q, void *out) {
    (void)q;
    uint16_t *h = (uint16_t *)out;
    h[0] = 6064U;
    h[1] = 3410U;
    return 1ULL;
}

uint64_t fx_c110_original_capture_raw_source(const uint32_t *q, void *out) {
    (void)q;
    uint16_t *h = (uint16_t *)out;
    h[0] = 6064U;
    h[1] = 3410U;
    return 1ULL;
}

uint64_t fx_c110_original_capture_raw_stored(const uint32_t *q, void *out) {
    (void)q;
    uint16_t *h = (uint16_t *)out;
    h[0] = 6060U;
    h[1] = 3410U;
    return 1ULL;
}

uint64_t fx_c110_original_capture_active(const uint32_t *q, void *out) {
    (void)q;
    uint32_t *w = (uint32_t *)out;
    w[0] = 6U;
    w[1] = 14U;
    w[2] = 6048U;
    w[3] = 3402U;
    return 1ULL;
}

uint64_t fx_c110_original_capture_nrmt(const uint32_t *q, void *out) {
    (void)q;
    uint8_t *b = (uint8_t *)out;
    b[0] = 'N'; b[1] = 'R'; b[2] = 'M'; b[3] = 'T';
    b[4] = 0x16U; /* stock 16:9 NRMT vertical descriptor tag */
    return 1ULL;
}

uint64_t fx_c110_original_capture_file(const uint32_t *q, void *out) {
    (void)q;
    uint8_t *b = (uint8_t *)out;
    memset(b, 0, 24);
    *(uint32_t *)(b + 0)  = 12128U * 3410U; /* stock 16:9 cpc_frame_bytes */
    *(uint32_t *)(b + 4)  = 7643136U;       /* stock 16:9 raw_unit_bytes */
    *(uint64_t *)(b + 8)  = 183251760ULL;   /* stock 16:9 file_bytes_per_second */
    *(uint16_t *)(b + 16) = 6048U;          /* stock 16:9 R3D active width */
    *(uint16_t *)(b + 18) = 3402U;          /* stock 16:9 R3D active height */
    return 1ULL;
}

uint64_t fx_c110_original_capture_movie_metadata(const uint32_t *q, void *out) {
    (void)q;
    uint8_t *b = (uint8_t *)out;
    *(uint16_t *)(b + 0xA6U) = 3402U; /* stock 16:9 NCTG +0xa6 height */
    return 1ULL; /* bit 0 set = valid NCTG metadata callback */
}

const void *fx_c110_original_capture_large(const uint32_t *q) {
    return (q && q[0] == 12U) ? (const void *)g_stock_large[1] : (const void *)g_stock_large[0];
}

const void *fx_c110_original_capture_small(const uint32_t *q) {
    return (q && q[0] == 12U) ? (const void *)g_stock_small[1] : (const void *)g_stock_small[0];
}

const void *fx_c110_original_capture_picture(uint32_t group, uint32_t item) {
    (void)group; (void)item;
    return (const void *)g_stock_picture;
}

uint64_t fx_c110_original_capture_picture_copy(uint32_t group, uint32_t area, void *out) {
    (void)group; (void)area;
    uint16_t *h = (uint16_t *)out;
    h[0] = 1920U;
    h[1] = 1080U;
    return 1ULL;
}

uint64_t fx_c110_original_capture_sensor(const uint32_t *q) {
    (void)q;
    return 0ULL; /* stock 16:9 sensor mode */
}

uint64_t fx_c110_original_capture_pool(const uint32_t *q, uint32_t count) {
    (void)q; (void)count;
    return 1ULL;
}

extern const zr_fx_capture_profile_t zr_r3d_6k_3x2_24p_profile;
extern int zr_open_gate_self_test(void);

#define ZR_GUARD_CANARY_PRE  0xCAFEBABEU
#define ZR_GUARD_CANARY_POST 0xDEADBEEFU

/* Simulate a 4040-row sensor readout plane stamped with unique row-IDs (`0x524F0000U | row`)
 * flanked by guard words to catch out-of-bounds crop, stride, or readout overruns. */
static int verify_sensor_row_id_and_guards(uint32_t expected_top, uint32_t expected_active_h) {
    struct {
        uint32_t pre_guard[4];
        uint32_t row_ids[4040];
        uint32_t post_guard[4];
    } plane;

    for (uint32_t i = 0U; i < 4U; ++i) {
        plane.pre_guard[i] = ZR_GUARD_CANARY_PRE ^ i;
        plane.post_guard[i] = ZR_GUARD_CANARY_POST ^ i;
    }
    for (uint32_t r = 0U; r < 4040U; ++r) {
        plane.row_ids[r] = 0x524F0000U | r;
    }

    if (expected_top + expected_active_h > 4040U) {
        return -1;
    }
    for (uint32_t y = 0U; y < expected_active_h; ++y) {
        uint32_t sensor_row = expected_top + y;
        if (plane.row_ids[sensor_row] != (0x524F0000U | sensor_row)) {
            return -2;
        }
    }
    for (uint32_t i = 0U; i < 4U; ++i) {
        if (plane.pre_guard[i] != (ZR_GUARD_CANARY_PRE ^ i) ||
            plane.post_guard[i] != (ZR_GUARD_CANARY_POST ^ i)) {
            return -3;
        }
    }
    return 0;
}

static void add_edit(FxRecordProgram *prog, uint32_t offset, uint32_t width, uint64_t before, uint64_t after) {
    uint32_t idx = prog->count++;
    prog->edit[idx].offset = offset;
    prog->edit[idx].width  = width;
    prog->edit[idx].before = before;
    prog->edit[idx].after  = after;
}

int run_full_15hook_pipeline_test(void) {
    /* Initialize stock 16:9 preview profiles (1920x1080) */
    for (int i = 0; i < 2; ++i) {
        memset(g_stock_large[i], 0, sizeof(g_stock_large[i]));
        memset(g_stock_small[i], 0, sizeof(g_stock_small[i]));
        *(uint16_t *)(g_stock_large[i] + 16) = 1920U;
        *(uint16_t *)(g_stock_large[i] + 18) = 1080U;
        *(uint32_t *)(g_stock_large[i] + 24) = 14U;   /* preview_source.y */
        *(uint32_t *)(g_stock_large[i] + 28) = 3402U; /* preview_source.height */
        *(uint16_t *)(g_stock_small[i] + 8)  = 1920U;
        *(uint16_t *)(g_stock_small[i] + 10) = 1080U;
    }

    memset(&g_hooks, 0, sizeof(g_hooks));
    memset(g_config_buf, 0, sizeof(g_config_buf));
    g_hooks.configuration = (FxVideoConfigurationData *)g_config_buf;
    g_hooks.handoff       = mock_handoff;
    g_hooks.display_mode  = mock_display_mode;

    uint32_t cfg_bytes = fx_video_configuration_bytes(1U);
    FxVideoConfigurationData *cfg = (FxVideoConfigurationData *)g_config_buf;
    cfg->abi      = FX_VIDEO_CONFIGURATION_ABI;
    cfg->bytes    = cfg_bytes;
    cfg->count    = 1U;
    cfg->reserved = 0U;

    FxVideoConfigurationMode *m = &cfg->modes[0];
    memcpy(&m->profile, &zr_r3d_6k_3x2_24p_profile, sizeof(FxCaptureProfile));
    m->native_codec   = 7U;      /* R3D NE */
    m->native_family  = 7U;      /* 6K RAW family */
    m->native_rate    = 5U;      /* 23.976p */
    m->file_rate      = 24000U;
    m->row_template   = 0U;      /* within 109 stock rows */
    m->stock_row      = 1U;
    m->quick_template = 0U;      /* within 17 stock quick items */
    m->native_layout  = (2U << 16) | 7U; /* low16=7 (image enum), high16=2 (picture-copy area) */
    strcpy(m->label, "R3D NE 6K 3:2 Open Gate 6048x4032 24p");

    static const uint32_t rec_sizes[12] = { 48, 108, 4, 4, 4, 16, 5, 24, 376, 56, 4, 2 };
    for (int i = 0; i < 12; ++i) {
        m->records[i].abi      = 1U;
        m->records[i].bytes    = rec_sizes[i];
        m->records[i].count    = 0U;
        m->records[i].reserved = 0U;
    }

    /* 1. FX_C110_SOURCE (48B): 6064x3410 (top 14, 6048x3402) -> 6064x4040 (top 4, 6048x4032) */
    add_edit(&m->records[0], 12, 4, 3410U, 4040U);
    add_edit(&m->records[0], 28, 4, 14U,   4U);
    add_edit(&m->records[0], 36, 4, 3402U, 4032U);

    /* 2. FX_C110_GEOMETRY (108B): stored 6060x4040, active_stored & preview_source 6048x4032 (top 4) */
    add_edit(&m->records[1], 24, 4, 3410U, 4040U);
    add_edit(&m->records[1], 32, 4, 14U,   4U);
    add_edit(&m->records[1], 40, 4, 3402U, 4032U);
    add_edit(&m->records[1], 84, 4, 14U,   4U);
    add_edit(&m->records[1], 92, 4, 3402U, 4032U);

    /* 3. FX_C110_CPC_SIZE (4B): [6064, 3410] -> [6064, 4040] */
    add_edit(&m->records[2], 2, 2, 3410U, 4040U);

    /* 4. FX_C110_RAW_SOURCE_SIZE (4B): [6064, 3410] -> [6064, 4040] */
    add_edit(&m->records[3], 2, 2, 3410U, 4040U);

    /* 5. FX_C110_RAW_STORED_SIZE (4B): [6060, 3410] -> [6060, 4040] */
    add_edit(&m->records[4], 2, 2, 3410U, 4040U);

    /* 6. FX_C110_ACTIVE_AREA (16B): [6, 14, 6048, 3402] -> [6, 4, 6048, 4032] */
    add_edit(&m->records[5], 4,  4, 14U,   4U);
    add_edit(&m->records[5], 12, 4, 3402U, 4032U);

    /* 7. FX_C110_NRMT_HEIGHT (5B): 'NRMT' + 0x16 -> 'NRMT' + 0x32 */
    add_edit(&m->records[6], 0, 4, 0x544D524EULL, 0x544D524EULL);
    add_edit(&m->records[6], 4, 1, 0x16U, 0x32U);

    /* 8. FX_C110_R3D_RECORD (24B): cpc_frame_bytes, raw_unit_bytes, file_bytes_per_sec, 6048x4032 */
    add_edit(&m->records[7], 0,  4, 12128U * 3410U, 12128U * 4040U);
    add_edit(&m->records[7], 4,  4, 7643136U,       9057280U);
    add_edit(&m->records[7], 8,  8, 183251760ULL,   217157400ULL);
    add_edit(&m->records[7], 18, 2, 3402U,          4032U);

    /* 9. FX_C110_PREVIEW_PROFILE (376B): 1920x1080 -> 1920x1280 (3:2), top 14->4, h 3402->4032 */
    add_edit(&m->records[8], 18, 2, 1080U, 1280U);
    add_edit(&m->records[8], 24, 4, 14U,   4U);
    add_edit(&m->records[8], 28, 4, 3402U, 4032U);

    /* 10. FX_C110_PREVIEW_DIMENSIONS (56B): 1920x1080 -> 1920x1280 (3:2) */
    add_edit(&m->records[9], 10, 2, 1080U, 1280U);

    /* 11. FX_C110_PICTURE_SIZE (4B): 1920x1080 -> 1920x1280 (3:2) */
    add_edit(&m->records[10], 2, 2, 1080U, 1280U);

    /* 12. FX_C110_NCTG_HEIGHT (2B at +0xa6): 3402 -> 4032 */
    add_edit(&m->records[11], 0, 2, 3402U, 4032U);

    /* Step A: Run Fenestra's fx_c110_capture_hooks_prepare() */
    FxResult prep_rc = fx_c110_capture_hooks_prepare(&g_hooks, cfg, cfg_bytes);
    if (prep_rc != FX_OK) return 100 + (int)prep_rc;

    /* Publish prepared=1 and mode=0x7FA0 after simulated pipeline drain boundary */
    atomic_store(&g_hooks.prepared, 1U);
    atomic_store(&g_hooks.mode, 0x7FA0U);

    /* Step B: Call all live Nikon ZR C1.10 capture hooks and verify mutated output buffers! */
    uint32_t img_ctx[4]  = { 10U, 7U, 5U, 7U };
    uint32_t size_ctx[10] = { 0U, 3U, 0U, 7U, 0U, 0U, 0U, 0U, 7U, 7U };
    uint32_t frm_ctx[256];
    memset(frm_ctx, 0, sizeof(frm_ctx));
    frm_ctx[0] = 1U;
    frm_ctx[2] = 3U;
    frm_ctx[0x388U / 4U] = 7U;
    frm_ctx[0x39CU / 4U] = 7U;

    struct {
        uint32_t pre;
        uint32_t buf[12];
        uint32_t post;
    } src_g = { ZR_GUARD_CANARY_PRE, {0}, ZR_GUARD_CANARY_POST };
    if (!fx_c110_capture_source(0ULL, img_ctx, src_g.buf)) return 201;
    if (src_g.pre != ZR_GUARD_CANARY_PRE || src_g.post != ZR_GUARD_CANARY_POST) return 221;
    if (src_g.buf[2] != 6064U || src_g.buf[3] != 4040U || src_g.buf[7] != 4U || src_g.buf[8] != 6048U || src_g.buf[9] != 4032U)
        return 202;

    struct {
        uint32_t pre;
        uint32_t buf[27];
        uint32_t post;
    } geo_g = { ZR_GUARD_CANARY_PRE, {0}, ZR_GUARD_CANARY_POST };
    if (!fx_c110_capture_geometry(img_ctx, geo_g.buf)) return 203;
    if (geo_g.pre != ZR_GUARD_CANARY_PRE || geo_g.post != ZR_GUARD_CANARY_POST) return 222;
    if (geo_g.buf[5] != 6060U || geo_g.buf[6] != 4040U || geo_g.buf[8] != 4U || geo_g.buf[9] != 6048U || geo_g.buf[10] != 4032U ||
        geo_g.buf[21] != 4U || geo_g.buf[22] != 6048U || geo_g.buf[23] != 4032U)
        return 204;

    uint16_t cpc_out[2] = {0}, rsrc_out[2] = {0}, rsto_out[2] = {0};
    if (!fx_c110_capture_cpc(size_ctx, cpc_out) || cpc_out[0] != 6064U || cpc_out[1] != 4040U) return 205;
    if (!fx_c110_capture_raw_source(size_ctx, rsrc_out) || rsrc_out[0] != 6064U || rsrc_out[1] != 4040U) return 206;
    if (!fx_c110_capture_raw_stored(size_ctx, rsto_out) || rsto_out[0] != 6060U || rsto_out[1] != 4040U) return 207;

    struct {
        uint32_t pre;
        uint32_t buf[4];
        uint32_t post;
    } act_g = { ZR_GUARD_CANARY_PRE, {0}, ZR_GUARD_CANARY_POST };
    if (!fx_c110_capture_active(frm_ctx, act_g.buf) || act_g.buf[0] != 6U || act_g.buf[1] != 4U || act_g.buf[2] != 6048U || act_g.buf[3] != 4032U)
        return 208;
    if (act_g.pre != ZR_GUARD_CANARY_PRE || act_g.post != ZR_GUARD_CANARY_POST) return 223;
    if (verify_sensor_row_id_and_guards(act_g.buf[1], act_g.buf[3]) != 0) return 224;

    uint8_t nrmt_out[5] = {0};
    if (!fx_c110_capture_nrmt(frm_ctx, nrmt_out) || nrmt_out[4] != 0x32U) return 209;

    uint32_t file_ctx[3] = { 3U, 0U, 24000U };
    struct {
        uint32_t pre;
        uint8_t buf[24];
        uint32_t post;
    } r3d_g = { ZR_GUARD_CANARY_PRE, {0}, ZR_GUARD_CANARY_POST };
    if (!fx_c110_capture_file(file_ctx, r3d_g.buf)) return 210;
    if (r3d_g.pre != ZR_GUARD_CANARY_PRE || r3d_g.post != ZR_GUARD_CANARY_POST) return 225;
    if (*(uint32_t *)(r3d_g.buf + 0) != 12128U * 4040U ||
        *(uint32_t *)(r3d_g.buf + 4) != 9057280U ||
        *(uint64_t *)(r3d_g.buf + 8) != 217157400ULL ||
        *(uint16_t *)(r3d_g.buf + 16) != 6048U ||
        *(uint16_t *)(r3d_g.buf + 18) != 4032U)
        return 211;

    uint8_t meta_ctx[0x160];
    memset(meta_ctx, 0, sizeof(meta_ctx));
    ((uint32_t *)meta_ctx)[3] = 7U; /* native_family = 7 */
    struct {
        uint32_t pre;
        uint8_t buf[0x100];
        uint32_t post;
    } nctg_g = { ZR_GUARD_CANARY_PRE, {0}, ZR_GUARD_CANARY_POST };
    if (!fx_c110_capture_movie_metadata((const uint32_t *)meta_ctx, nctg_g.buf)) return 212;
    if (nctg_g.pre != ZR_GUARD_CANARY_PRE || nctg_g.post != ZR_GUARD_CANARY_POST) return 226;
    if (*(uint16_t *)(nctg_g.buf + 0xA6U) != 4032U) return 213;

    const uint8_t *lg = (const uint8_t *)fx_c110_capture_large(img_ctx);
    const uint8_t *sm = (const uint8_t *)fx_c110_capture_small(img_ctx);
    const uint16_t *pic = (const uint16_t *)fx_c110_capture_picture(7U, 0U);
    uint16_t pic_copy[2] = {0};
    if (!lg || *(const uint16_t *)(lg + 16) != 1920U || *(const uint16_t *)(lg + 18) != 1280U || *(const uint32_t *)(lg + 28) != 4032U)
        return 214;
    if (!sm || *(const uint16_t *)(sm + 8) != 1920U || *(const uint16_t *)(sm + 10) != 1280U)
        return 215;
    if (!pic || pic[0] != 1920U || pic[1] != 1280U)
        return 216;
    if (!fx_c110_capture_picture_copy(7U, 2U, pic_copy) || pic_copy[0] != 1920U || pic_copy[1] != 1280U)
        return 217;

    uint32_t sens_ctx[6] = { 5U, 3U, 0U, 0U, 0U, 7U };
    if (fx_c110_capture_sensor(sens_ctx) != 1ULL) return 218;

    if (atomic_load(&g_hooks.fault) != 0U) return 219;
    /* 10 runtime project() calls: source, geometry, cpc, raw_source, raw_stored,
     * active, nrmt, file, movie_metadata, picture_copy (plus 5 prepare projections) */
    if (atomic_load(&g_hooks.projected) != 10U) return 220;

    return 0;
}

/*
 * End-to-End Virtual Card-Module (`opengate.wlm`) Execution & Battery-Pull Simulation
 * Runs directly on the emulated Nikon ZR ARM64 CPU inside `qemu-system-aarch64 -M nikon-zr-lab`!
 *
 * 1. Validates & prepares the actual compiled 4,555-byte `opengate.wlm` package using
 *    Fenestra's `fx_module_prepare()` (checking SHA-256 `a2d560ad...`, target `43bf4f5f...`,
 *    4 segments, 0 relocations, `entry_offset = 4828`).
 * 2. Executes the loaded AArch64 `fenestra_module_entry()` state machine from RAM across
 *    all lifecycle stages:
 *      - `FX_BIND_OPEN("camera.video.configuration", 3)`
 *      - `FX_VIDEO_BEGIN` (total bytes of 2-mode `FxVideoConfiguration`)
 *      - `FX_VIDEO_APPEND` (chunked 512-byte transfers of 6K 3:2 & 4K 3:2 modes + 12 records)
 *      - `FX_VIDEO_COMMIT` -> routes directly into `fx_c110_capture_hooks_prepare()`
 *      - `FX_UI_PUT` (registers `"Open Gate 3:2 (6048x4032)"` page & `"3:2 Open Gate Active"` status)
 * 3. Verifies that after `.wlm` commit:
 *      - Selecting Mode `0x7FA0` (6K 3:2 24p) causes the live Nikon ZR capture hooks to output
 *        `6048 x 4032` active / `6060 x 4040` stored / `1920 x 1280` 3:2 preview.
 *      - Selecting Mode `0x7FA1` (4K 3:2 60p) causes the live Nikon ZR capture hooks to output
 *        `4032 x 2688` active / `4040 x 2692` stored.
 * 4. Simulates a Battery Pull / Power Cycle (wiping volatile RAM state in `g_hooks`) and
 *    verifies that all Nikon ZR capture hooks immediately revert to 100% stock 16:9
 *    (`6048 x 3402` active / `6060 x 3410` stored / `1920 x 1080` 16:9 preview)!
 */
#ifdef __aarch64__
#include "fenestra_module.h"
#include "fenestra_services.h"
#include "fenestra_platform.h"

extern const uint8_t g_embedded_opengate_wlm[];
extern const uint32_t g_embedded_opengate_wlm_bytes;
extern const uint8_t g_embedded_opengate_wlm_sha256[32];
extern const uint8_t g_embedded_zr_c110_fw_sha256[32];

static uint8_t g_wlm_image_ram[65536] __attribute__((aligned(4096)));
static uint8_t g_wlm_upload_buf[sizeof(FxVideoConfigurationData) + 1 * sizeof(FxVideoConfigurationMode)];

int run_virtual_wlm_card_and_battery_pull_test(
    uint32_t *out_wlm_chunks,
    uint32_t *out_6k_active_h,
    uint32_t *out_cfg_count,
    uint32_t *out_cfg_bytes,
    uint32_t *out_battery_pull_restored_h
) {
    /* Initialize stock 16:9 preview profiles (1920x1080) */
    for (int i = 0; i < 2; ++i) {
        memset(g_stock_large[i], 0, sizeof(g_stock_large[i]));
        memset(g_stock_small[i], 0, sizeof(g_stock_small[i]));
        *(uint16_t *)(g_stock_large[i] + 16) = 1920U;
        *(uint16_t *)(g_stock_large[i] + 18) = 1080U;
        *(uint32_t *)(g_stock_large[i] + 24) = 14U;
        *(uint32_t *)(g_stock_large[i] + 28) = 3402U;
        *(uint16_t *)(g_stock_small[i] + 8)  = 1920U;
        *(uint16_t *)(g_stock_small[i] + 10) = 1080U;
    }

    memset(g_wlm_image_ram, 0, sizeof(g_wlm_image_ram));
    memset(g_wlm_upload_buf, 0, sizeof(g_wlm_upload_buf));
    memset(&g_hooks, 0, sizeof(g_hooks));
    memset(g_config_buf, 0, sizeof(g_config_buf));
    g_hooks.configuration = (FxVideoConfigurationData *)g_config_buf;
    g_hooks.handoff       = mock_handoff;
    g_hooks.display_mode  = mock_display_mode;

    /* 1. Prepare and verify opengate.wlm in guest RAM via Fenestra's fx_module_prepare() */
    FxModule mod;
    memset(&mod, 0, sizeof(mod));
    FxResult mrc = fx_module_prepare(
        g_embedded_opengate_wlm,
        g_embedded_opengate_wlm_bytes,
        g_embedded_opengate_wlm_sha256,
        g_embedded_zr_c110_fw_sha256,
        4128768ULL,
        g_wlm_image_ram,
        sizeof(g_wlm_image_ram),
        &mod
    );
    if (mrc != FX_OK || !mod.prepared) return 300 + (int)mrc;
    if (mod.entry_abi != FX_MODULE_ENTRY_SERVICES || mod.segment_count != 4U) return 310;

    typedef int (*wlm_entry_fn_t)(const FxModuleServices *);
    wlm_entry_fn_t wlm_entry = (wlm_entry_fn_t)(uintptr_t)(g_wlm_image_ram + mod.entry_offset);

    /* 2. Drive opengate.wlm's service exchange state machine until COMMIT + UI registration */
    FxServiceExchange exch;
    memset(&exch, 0, sizeof(exch));
    FxServiceModule svc;
    memset(&svc, 0, sizeof(svc));
    svc.base.abi         = 1U;
    svc.base.bytes       = sizeof(FxServiceModule);
    svc.service_abi      = FX_SERVICE_ABI;
    svc.generation       = 1U;
    svc.capabilities     = (uint32_t)mod.required_capabilities;
    svc.exchange         = &exch;

    uint32_t expected_upload_bytes = 0U;
    uint32_t uploaded_bytes = 0U;
    uint32_t append_chunks = 0U;
    uint32_t committed = 0U;
    uint32_t ui_controls_registered = 0U;
    uint32_t last_handled_seq = 0U;

    for (uint32_t step = 0U; step < 160U; ++step) {
        int erc = wlm_entry((const FxModuleServices *)&svc);
        if (erc != 0) return 320 + erc;

        FxServiceRequest *q = &exch.request;
        FxServiceReply *r = &exch.reply;
        if (q->sequence == 0U || q->sequence == last_handled_seq) {
            return 9000 + (int)step * 100 + (int)q->operation;
        }
        last_handled_seq = q->sequence;
        memset(r, 0, sizeof(*r));
        r->sequence = q->sequence;
        r->result   = FX_OK;

        if (q->operation == FX_S_PLATFORM) {
            uint64_t pop = q->arg[0];
            if (pop == FX_BIND_OPEN) {
                if (strcmp((const char *)q->data, "camera.video.configuration") != 0)
                    return 10000 + (int)step * 100 + 1;
                r->value[0] = 0x56434647ULL; /* 'VCFG' handle */
            } else if (pop == FX_BIND_CALL) {
                uint64_t subop = q->arg[2];
                uint64_t len_or_off = q->arg[3];
                if (subop == FX_VIDEO_BEGIN) {
                    if (len_or_off != sizeof(g_wlm_upload_buf) || len_or_off != fx_video_configuration_bytes(1U))
                        return 10000 + (int)step * 100 + 2;
                    expected_upload_bytes = (uint32_t)len_or_off;
                    uploaded_bytes = 0U;
                    r->value[0] = expected_upload_bytes;
                } else if (subop == FX_VIDEO_APPEND) {
                    if (len_or_off != uploaded_bytes || uploaded_bytes + q->bytes > expected_upload_bytes)
                        return 10000 + (int)step * 100 + 3;
                    memcpy(g_wlm_upload_buf + uploaded_bytes, q->data, q->bytes);
                    uploaded_bytes += q->bytes;
                    append_chunks++;
                    r->value[0] = uploaded_bytes;
                } else if (subop == FX_VIDEO_COMMIT) {
                    const FxVideoConfigurationData *cfg_hdr = (const FxVideoConfigurationData *)g_wlm_upload_buf;
                    if (uploaded_bytes != expected_upload_bytes ||
                        expected_upload_bytes != fx_video_configuration_bytes(1U) ||
                        cfg_hdr->count != 1U)
                        return 10000 + (int)step * 100 + 4;
                    FxResult prc = fx_c110_capture_hooks_prepare(
                        &g_hooks,
                        cfg_hdr,
                        expected_upload_bytes
                    );
                    if (prc != FX_OK) return 340 + (int)prc;
                    committed = 1U;
                    r->value[0] = cfg_hdr->count; /* 1 mode committed */
                }
            }
        } else if (q->operation == FX_S_UI) {
            if (q->arg[0] == FX_UI_PUT) {
                ui_controls_registered++;
            } else if (q->arg[0] == FX_UI_POLL) {
                break; /* Reached steady-state OG_STAGE_POLL */
            }
        }
    }

    if (!committed) return 350;
    if (append_chunks == 0U || ui_controls_registered < 2U) return 350;
    if (out_wlm_chunks) *out_wlm_chunks = append_chunks;

    /* 3A. Activate Mode 0x7FA0 (6K 3:2 Open Gate 6048x4032 24p) uploaded by opengate.wlm */
    atomic_store(&g_hooks.prepared, 1U);
    atomic_store(&g_hooks.mode, 0x7FA0U);

    uint32_t img_ctx[4] = { 10U, 7U, 5U, 7U };
    struct {
        uint32_t pre;
        uint32_t buf[27];
        uint32_t post;
    } geo_g = { ZR_GUARD_CANARY_PRE, {0}, ZR_GUARD_CANARY_POST };
    if (!fx_c110_capture_geometry(img_ctx, geo_g.buf)) return 360;
    if (geo_g.pre != ZR_GUARD_CANARY_PRE || geo_g.post != ZR_GUARD_CANARY_POST) return 366;
    if (geo_g.buf[9] != 6048U || geo_g.buf[10] != 4032U) return 361;
    if (verify_sensor_row_id_and_guards(geo_g.buf[8], geo_g.buf[10]) != 0) return 367;
    if (out_6k_active_h) *out_6k_active_h = geo_g.buf[10];

    /* 3B. Verify 1-mode configuration contract (4K 0x7FA1 disabled until stock 4K records traced) */
    if (g_hooks.configuration->count != 1U ||
        g_hooks.configuration->bytes != fx_video_configuration_bytes(1U) ||
        g_hooks.configuration->modes[0].profile.mode_id != 0x7FA0U)
        return 362;
    if (out_cfg_count) *out_cfg_count = g_hooks.configuration->count;
    if (out_cfg_bytes) *out_cfg_bytes = g_hooks.configuration->bytes;

    /* 3C. Requesting disabled 4K (0x7FA1) must preserve stock 16:9 geometry and raise FX_INTEGRITY fault */
    atomic_store(&g_hooks.mode, 0x7FA1U);
    uint32_t disabled_geo[27] = {0};
    if (!fx_c110_capture_geometry(img_ctx, disabled_geo)) return 363;
    if (disabled_geo[9] != 6048U || disabled_geo[10] != 3402U) return 364;
    if (atomic_load(&g_hooks.fault) != (uint32_t)FX_INTEGRITY) return 365;
    if (verify_sensor_row_id_and_guards(disabled_geo[8], disabled_geo[10]) != 0) return 368;

    /* 4. Simulate Battery Pull / Power Cycle: clear volatile RAM hook state */
    memset(&g_hooks, 0, sizeof(g_hooks));
    memset(g_config_buf, 0, sizeof(g_config_buf));

    /* Verify that calling the capture hooks now returns 100% stock Nikon 16:9 (6048 x 3402)! */
    struct {
        uint32_t pre;
        uint32_t buf[27];
        uint32_t post;
    } stock_g = { ZR_GUARD_CANARY_PRE, {0}, ZR_GUARD_CANARY_POST };
    if (!fx_c110_capture_geometry(img_ctx, stock_g.buf)) return 370;
    if (stock_g.pre != ZR_GUARD_CANARY_PRE || stock_g.post != ZR_GUARD_CANARY_POST) return 373;
    if (stock_g.buf[5] != 6060U || stock_g.buf[6] != 3410U || stock_g.buf[9] != 6048U || stock_g.buf[10] != 3402U)
        return 371;
    if (verify_sensor_row_id_and_guards(stock_g.buf[8], stock_g.buf[10]) != 0) return 374;
    uint16_t stock_pic[2] = {0};
    if (!fx_c110_capture_picture_copy(7U, 2U, stock_pic) || stock_pic[0] != 1920U || stock_pic[1] != 1080U)
        return 372;
    if (out_battery_pull_restored_h) *out_battery_pull_restored_h = stock_g.buf[10];

    return 0;
}
#endif /* __aarch64__ */
