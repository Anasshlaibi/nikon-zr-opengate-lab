/*
 * Fenestra Nikon ZR 3:2 Open Gate (6048x4032 24p & 4032x2688 60p) Loadable Card Module (.wlm)
 * STRICTLY EMULATOR ONLY - DO_NOT_FLASH
 *
 * Compiles via `host/build_sdk_module.py` into a verified AArch64 PIE `.wlm` package
 * (`opengate.wlm`) that opens `"camera.video.configuration"` (version 3) and executes
 * the 3-step atomic upload transaction:
 *   1. FX_VIDEO_BEGIN  (total byte count of FxVideoConfiguration)
 *   2. FX_VIDEO_APPEND (chunked 512-byte transfers of our 6K 3:2 & 4K 3:2 modes + 12 record programs)
 *   3. FX_VIDEO_COMMIT (triggers fx_c110_capture_hooks_prepare() & attaches 3:2 rows to the 109-row menu & 17-item i-Menu)
 *   4. FX_UI_PUT       (registers the "Open Gate 3:2 (6048x4032)" status page in WonderLantern menu)
 */

#include "fenestra_sdk.h"
#include "fenestra_video_configuration.h"

enum {
    OG_STAGE_INIT = 0,
    OG_STAGE_OPEN_VCFG,
    OG_STAGE_BEGIN,
    OG_STAGE_APPEND,
    OG_STAGE_COMMIT,
    OG_STAGE_UI_PAGE,
    OG_STAGE_UI_STATUS,
    OG_STAGE_POLL
};

static FxSdkClient g_client;
static uint32_t g_stage;
static uint64_t g_vcfg_handle;
static uint32_t g_upload_offset;
static uint32_t g_committed;
static FxVideoConfiguration g_cfg;

static void og_add_edit(FxRecordProgram *prog, uint32_t offset, uint32_t width,
                        uint64_t before, uint64_t after) {
    uint32_t i = prog->count++;
    prog->edit[i].offset = offset;
    prog->edit[i].width  = width;
    prog->edit[i].before = before;
    prog->edit[i].after  = after;
}

static void og_copy_str(char *dst, uint32_t cap, const char *src) {
    uint32_t i = 0U;
    while (i + 1U < cap && src[i]) {
        dst[i] = src[i];
        ++i;
    }
    while (i < cap) {
        dst[i++] = '\0';
    }
}

static void og_build_configuration(void) {
    static const uint32_t rec_sizes[FX_VIDEO_RECORDS] = {
        48U, 108U, 4U, 4U, 4U, 16U, 5U, 24U, 376U, 56U, 4U, 2U
    };
    uint8_t *raw = (uint8_t *)&g_cfg;
    for (uint32_t i = 0U; i < sizeof(g_cfg); ++i) raw[i] = 0U;

    g_cfg.abi      = FX_VIDEO_CONFIGURATION_ABI;
    g_cfg.bytes    = (uint32_t)sizeof(g_cfg);
    g_cfg.count    = 2U;
    g_cfg.reserved = 0U;

    /* Mode 0: R3D NE 6K 3:2 Open Gate 6048x4032 23.976p (0x7FA0) */
    FxVideoConfigurationMode *m0 = &g_cfg.modes[0];
    m0->profile.abi                   = FX_CAPTURE_ABI;
    m0->profile.bytes                 = (uint32_t)sizeof(FxCaptureProfile);
    m0->profile.mode_id               = 0x7FA0U;
    m0->profile.codec                 = FX_CAPTURE_CODEC_R3D;
    m0->profile.source                = (FxCaptureSize){ 6064U, 4040U };
    m0->profile.stored                = (FxCaptureSize){ 6060U, 4040U };
    m0->profile.active_source         = (FxCaptureRect){ 8U, 4U, 6048U, 4032U };
    m0->profile.active_stored         = (FxCaptureRect){ 6U, 4U, 6048U, 4032U };
    m0->profile.receiver_x            = 2U;
    m0->profile.receiver_y            = 0U;
    m0->profile.fps_num               = 24000U;
    m0->profile.fps_den               = 1001U;
    m0->profile.cpc_pitch             = 12128U;
    m0->profile.cpc_frame_bytes       = 12128U * 4040U;
    m0->profile.raw_unit_bytes        = 9057280U;
    m0->profile.raw_count             = 120U;
    m0->profile.raw_total_bytes       = 1086873600ULL;
    m0->profile.raw_region_capacity   = 1086873600ULL;
    m0->profile.file_bytes_per_second = 217157400ULL;
    m0->profile.preview               = (FxCaptureSize){ 1920U, 1280U };
    m0->profile.preview_source        = (FxCaptureRect){ 8U, 4U, 6048U, 4032U };
    m0->profile.sensor_mode           = 1U;
    m0->profile.sensor_profile        = 1U;

    m0->native_codec   = 7U;
    m0->native_family  = 7U;
    m0->native_rate    = 5U;
    m0->file_rate      = 24000U;
    m0->row_template   = 0U;
    m0->stock_row      = 1U;
    m0->quick_template = 0U;
    m0->native_layout  = (2U << 16) | 7U;
    og_copy_str(m0->label, sizeof(m0->label), "R3D NE 6K 3:2 Open Gate 6048x4032 24p");

    for (uint32_t r = 0U; r < FX_VIDEO_RECORDS; ++r) {
        m0->records[r].abi   = 1U;
        m0->records[r].bytes = rec_sizes[r];
    }
    og_add_edit(&m0->records[0],  12U, 4U, 3410U, 4040U);
    og_add_edit(&m0->records[0],  28U, 4U, 14U,   4U);
    og_add_edit(&m0->records[0],  36U, 4U, 3402U, 4032U);
    og_add_edit(&m0->records[1],  24U, 4U, 3410U, 4040U);
    og_add_edit(&m0->records[1],  32U, 4U, 14U,   4U);
    og_add_edit(&m0->records[1],  40U, 4U, 3402U, 4032U);
    og_add_edit(&m0->records[1],  84U, 4U, 14U,   4U);
    og_add_edit(&m0->records[1],  92U, 4U, 3402U, 4032U);
    og_add_edit(&m0->records[2],   2U, 2U, 3410U, 4040U);
    og_add_edit(&m0->records[3],   2U, 2U, 3410U, 4040U);
    og_add_edit(&m0->records[4],   2U, 2U, 3410U, 4040U);
    og_add_edit(&m0->records[5],   4U, 4U, 14U,   4U);
    og_add_edit(&m0->records[5],  12U, 4U, 3402U, 4032U);
    og_add_edit(&m0->records[6],   0U, 4U, 0x544D524EULL, 0x544D524EULL);
    og_add_edit(&m0->records[6],   4U, 1U, 0x16U, 0x32U);
    og_add_edit(&m0->records[7],   0U, 4U, 12128U * 3410U, 12128U * 4040U);
    og_add_edit(&m0->records[7],   4U, 4U, 7643136U,       9057280U);
    og_add_edit(&m0->records[7],   8U, 8U, 183251760ULL,   217157400ULL);
    og_add_edit(&m0->records[7],  18U, 2U, 3402U,          4032U);
    og_add_edit(&m0->records[8],  18U, 2U, 1080U, 1280U);
    og_add_edit(&m0->records[8],  24U, 4U, 14U,   4U);
    og_add_edit(&m0->records[8],  28U, 4U, 3402U, 4032U);
    og_add_edit(&m0->records[9],  10U, 2U, 1080U, 1280U);
    og_add_edit(&m0->records[10],  2U, 2U, 1080U, 1280U);
    og_add_edit(&m0->records[11],  0U, 2U, 3402U, 4032U);

    /* Mode 1: R3D NE 4K 3:2 Open Gate 4032x2688 59.94p (0x7FA1) */
    FxVideoConfigurationMode *m1 = &g_cfg.modes[1];
    *m1 = *m0;
    m1->profile.mode_id               = 0x7FA1U;
    m1->profile.source                = (FxCaptureSize){ 4040U, 2692U };
    m1->profile.stored                = (FxCaptureSize){ 4040U, 2692U };
    m1->profile.active_source         = (FxCaptureRect){ 4U, 2U, 4032U, 2688U };
    m1->profile.active_stored         = (FxCaptureRect){ 4U, 2U, 4032U, 2688U };
    m1->profile.receiver_x            = 0U;
    m1->profile.receiver_y            = 0U;
    m1->profile.fps_num               = 60000U;
    m1->profile.fps_den               = 1001U;
    m1->profile.cpc_pitch             = 8080U;
    m1->profile.cpc_frame_bytes       = 8080U * 2692U;
    m1->profile.file_bytes_per_second = 240000000ULL;
    m1->profile.preview_source        = (FxCaptureRect){ 4U, 2U, 4032U, 2688U };
    m1->profile.sensor_mode           = 2U;
    m1->profile.sensor_profile        = 2U;
        /* Mode 1 (4K 3:2 Open Gate) is registered on family 8 (4K RAW family) */
        m1->native_family                 = 8U;
        m1->native_rate                   = 2U;
        m1->file_rate                     = 60000U;
        m1->row_template                  = 1U;
        m1->stock_row                     = 2U;
        m1->quick_template                = 1U;
        og_copy_str(m1->label, sizeof(m1->label), "R3D NE 4K 3:2 Open Gate 4032x2688 60p");
    }

int fenestra_module_entry(const FxModuleServices *base) {
    if (!base || base->bytes != sizeof(FxServiceModule)) return 1;
    const FxServiceModule *api = (const FxServiceModule *)base;
    if (api->service_abi != FX_SERVICE_ABI || !api->exchange) return 2;

    if (g_stage == OG_STAGE_INIT) {
        og_build_configuration();
        g_stage = OG_STAGE_OPEN_VCFG;
    }

    if (g_client.pending) {
        FxServiceReply reply;
        FxResult taken = fx_sdk_take(&g_client, api, &reply);
        if (taken == FX_BUSY) return 0;
        if (taken != FX_OK) return 3;
        if (reply.result == FX_BUSY) {
            /* Retry current stage on next entry */
        } else if (g_stage == OG_STAGE_OPEN_VCFG) {
            if (reply.result == FX_OK) {
                g_vcfg_handle = reply.value[0];
                g_upload_offset = 0U;
                g_stage = OG_STAGE_BEGIN;
            } else {
                g_stage = OG_STAGE_UI_PAGE;
            }
        } else if (g_stage == OG_STAGE_BEGIN) {
            if (reply.result == FX_OK) g_stage = OG_STAGE_APPEND;
            else g_stage = OG_STAGE_UI_PAGE;
        } else if (g_stage == OG_STAGE_APPEND) {
            if (reply.result == FX_OK) {
                g_upload_offset = (uint32_t)reply.value[0];
                if (g_upload_offset >= sizeof(g_cfg)) g_stage = OG_STAGE_COMMIT;
            } else {
                g_stage = OG_STAGE_UI_PAGE;
            }
        } else if (g_stage == OG_STAGE_COMMIT) {
            if (reply.result == FX_OK) g_committed = 1U;
            g_stage = OG_STAGE_UI_PAGE;
        } else if (g_stage == OG_STAGE_UI_PAGE) {
            if (reply.result == FX_OK) g_stage = OG_STAGE_UI_STATUS;
            else return 4;
        } else if (g_stage == OG_STAGE_UI_STATUS) {
            if (reply.result == FX_OK) g_stage = OG_STAGE_POLL;
            else return 5;
        }
    }

    FxResult r = FX_OK;
    if (g_stage == OG_STAGE_OPEN_VCFG) {
        r = fx_sdk_open(&g_client, api, "camera.video.configuration", FX_VIDEO_BINDING_VERSION);
    } else if (g_stage == OG_STAGE_BEGIN) {
        r = fx_sdk_platform(&g_client, api, FX_BIND_CALL, g_vcfg_handle,
                            FX_VIDEO_BEGIN, sizeof(g_cfg), 0, 0U);
    } else if (g_stage == OG_STAGE_APPEND) {
        uint32_t rem = (uint32_t)sizeof(g_cfg) - g_upload_offset;
        uint32_t chunk = rem > 512U ? 512U : rem;
        r = fx_sdk_platform(&g_client, api, FX_BIND_CALL, g_vcfg_handle,
                            FX_VIDEO_APPEND, g_upload_offset,
                            ((const uint8_t *)&g_cfg) + g_upload_offset, chunk);
    } else if (g_stage == OG_STAGE_COMMIT) {
        r = fx_sdk_platform(&g_client, api, FX_BIND_CALL, g_vcfg_handle,
                            FX_VIDEO_COMMIT, 0U, 0, 0U);
    } else if (g_stage == OG_STAGE_UI_PAGE) {
        FxUiControl page = {
            .abi = 1U, .bytes = sizeof(page), .id = 1U, .parent = 0U,
            .kind = FX_UI_PAGE, .flags = FX_UI_VISIBLE | FX_UI_ENABLED
        };
        og_copy_str(page.label, sizeof(page.label), "Open Gate 3:2 (6048x4032)");
        r = fx_sdk_ui(&g_client, api, &page);
    } else if (g_stage == OG_STAGE_UI_STATUS) {
        FxUiControl item = {
            .abi = 1U, .bytes = sizeof(item), .id = 2U, .parent = 1U,
            .kind = FX_UI_ACTION, .flags = FX_UI_VISIBLE | FX_UI_ENABLED
        };
        og_copy_str(item.label, sizeof(item.label),
                    g_committed ? "3:2 Open Gate Active (6K 24p / 4K 60p)"
                                : "3:2 Open Gate Registered (Standby)");
        r = fx_sdk_ui(&g_client, api, &item);
    } else {
        r = fx_sdk_events(&g_client, api);
    }
    return r == FX_OK ? 0 : 6;
}
