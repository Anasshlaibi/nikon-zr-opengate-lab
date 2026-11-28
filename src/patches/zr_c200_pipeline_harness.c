/*
 * Parameterized Nikon ZR C 2.00 (`eg2210_020020.b`, 89,067,221 bytes) 3:2 Open Gate Harness
 * STRICTLY EMULATOR ONLY - DO_NOT_FLASH
 *
 * Enforces strict separation between C1.10 assumptions and C2.00 qualification:
 *   1. Requires `qualified_for_c200 == 1` and `crc16_xmodem_valid == 1` for real C2.00 sign-off.
 *   2. Enforces the 5-state hook evidence taxonomy (`ZR_HOOK_NO_MATCH` .. `ZR_HOOK_FUNCTION_EQUIVALENCE_CONFIRMED`):
 *      a unique 16-byte SHA-256 preimage match (`ZR_HOOK_UNIQUE_MATCH`) is NOT sufficient; every one of
 *      the 15 hooks must reach `ZR_HOOK_FUNCTION_EQUIVALENCE_CONFIRMED` (4).
 *   3. Enforces the 4-state data provenance taxonomy (`ZR_PROV_DIRECTLY_RECOVERED_C200` .. `ZR_PROV_HYPOTHETICAL`):
 *      rejects any record layout or resource 80 pool geometry whose provenance is still
 *      `ZR_PROV_INFERRED_FROM_C110` or `ZR_PROV_HYPOTHETICAL`.
 *   4. Rejects any candidate code cave unless `cave_plaintext_all_zero == 1`,
 *      `cave_mmu_executable == 1`, and `cave_xref_count == 0` (across B/BL, B.cond/CBZ/TBZ,
 *      ADR, ADRP+ADD/LDR page pairs, LDR literals, and 32/64-bit pointers).
 */

#define EMULATOR_ONLY_DO_NOT_FLASH 1
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "fenestra_c110_capture_hooks.h"
#include "opengate_3x2_spec.h"

#define ZR_C200_MAIN_PAYLOAD_BYTES  89067221U
#define ZR_C200_ROM_BASE            0x40160000ULL
#define ZR_C200_ROM_LIMIT           (ZR_C200_ROM_BASE + ZR_C200_MAIN_PAYLOAD_BYTES)

/* Issue 2B: 5-level hook evidence taxonomy */
typedef enum {
    ZR_HOOK_NO_MATCH                       = 0,
    ZR_HOOK_AMBIGUOUS_MATCH                = 1,
    ZR_HOOK_UNIQUE_MATCH                   = 2,
    ZR_HOOK_INSTRUCTION_VALIDATED          = 3,
    ZR_HOOK_FUNCTION_EQUIVALENCE_CONFIRMED = 4
} zr_hook_evidence_status_t;

/* Issue 2C: 4-level structure/constant provenance taxonomy */
typedef enum {
    ZR_PROV_HYPOTHETICAL            = 0,
    ZR_PROV_INFERRED_FROM_C110      = 1,
    ZR_PROV_CALCULATED_FROM_C200    = 2,
    ZR_PROV_DIRECTLY_RECOVERED_C200 = 3
} zr_data_provenance_t;

typedef struct {
    char     member_name[16];           /* Must be "eg2210_020020.b" */
    uint32_t main_payload_bytes;        /* Must be 89,067,221 */
    uint16_t crc16_xmodem_valid;        /* Must be 1 (verified against 2-byte member CRC-16) */
    uint16_t qualified_for_c200;        /* Must be 1 (0 = unverified/synthetic) */
    uint64_t rom_base;                  /* Must be 0x40160000 */

    /* Code cave qualification flags (caution: identical ciphertext alone is NOT proof!)
     * Separately tracks both the 128 KiB primary window (0x401A0000..0x401C0000) and
     * the 256 KiB extended window (0x401C0000..0x40200000, totaling 384 KiB). */
    uint64_t code_cave_va;
    uint32_t code_cave_bytes;               /* 0x20000 (128 KiB) or 0x60000 (384 KiB) */
    uint8_t  cave_128k_plaintext_all_zero;  /* 1 only after 0x401A0000..0x401C0000 verified == 0x00 */
    uint8_t  cave_384k_plaintext_all_zero;  /* 1 only after 0x401A0000..0x40200000 verified == 0x00 */
    uint8_t  cave_mmu_executable;           /* 1 only after EL1 MMU translation table check */
    uint32_t cave_128k_xref_count;          /* Must be 0 for 128 KiB reservation */
    uint32_t cave_384k_xref_count;          /* Must be 0 if 384 KiB reservation is requested */

    /* 15 C2.00 capture hook sites mapped from eg2210_020020.b */
    uint64_t hook_va[15];
    uint8_t  hook_evidence_status[15];  /* Must all reach ZR_HOOK_FUNCTION_EQUIVALENCE_CONFIRMED (4) */

    /* 12 C2.00 record projection sizes & their provenance tags */
    uint32_t record_bytes[12];
    uint8_t  record_provenance[12];     /* Must be >= ZR_PROV_CALCULATED_FROM_C200 (2) */

    /* C2.00 resource 80 R3D NE pool descriptor parameters & provenance */
    uint32_t r3d_pool_total_bytes;
    uint32_t r3d_pool_slot_bytes;
    uint32_t r3d_pool_slot_count;
    uint8_t  r3d_pool_provenance;       /* Must be >= ZR_PROV_CALCULATED_FROM_C200 (2) */
} zr_c200_target_descriptors_t;

enum {
    ZR_C200_OK                      = 0,
    ZR_C200_ERR_NULL                = 1,
    ZR_C200_ERR_MEMBER_IDENTITY     = 2,
    ZR_C200_ERR_NOT_QUALIFIED       = 3,
    ZR_C200_ERR_CAVE_UNQUALIFIED    = 4,
    ZR_C200_ERR_HOOK_UNMAPPED       = 5,
    ZR_C200_ERR_HOOK_EVIDENCE_WEAK  = 6,
    ZR_C200_ERR_PROVENANCE_UNPROVEN = 7,
    ZR_C200_ERR_PROFILE_INVALID     = 8
};

/*
 * Validates that a C2.00 target descriptor table satisfies all qualification gates:
 * 1. Member identity ("eg2210_020020.b", 89,067,221 B, CRC-16 valid, rom_base 0x40160000)
 * 2. Explicit `qualified_for_c200 == 1` gate
 * 3. Code-cave qualification (plaintext all-zero, MMU executable, zero xrefs across all categories)
 * 4. All 15 C2.00 capture hooks within C2.00 ROM bounds, 4-byte aligned, non-colliding, and at
 *    evidence level `ZR_HOOK_FUNCTION_EQUIVALENCE_CONFIRMED` (rejects `UNIQUE_MATCH` alone!)
 * 5. All 12 record sizes and resource 80 pool parameters backed by C2.00 provenance
 *    (`ZR_PROV_DIRECTLY_RECOVERED_C200` or `ZR_PROV_CALCULATED_FROM_C200`, rejecting `INFERRED_FROM_C110`)
 */
int zr_c200_validate_target_descriptors(const zr_c200_target_descriptors_t *t) {
    if (!t) return ZR_C200_ERR_NULL;
    if (strcmp(t->member_name, "eg2210_020020.b") != 0 ||
        t->main_payload_bytes != ZR_C200_MAIN_PAYLOAD_BYTES ||
        t->crc16_xmodem_valid != 1U ||
        t->rom_base != ZR_C200_ROM_BASE) {
        return ZR_C200_ERR_MEMBER_IDENTITY;
    }
    if (t->qualified_for_c200 != 1U) {
        return ZR_C200_ERR_NOT_QUALIFIED;
    }

    /* Enforce code-cave caution: identical ciphertext is NOT enough, and 128 KiB vs 384 KiB
     * windows are qualified independently rather than assumed interchangeable! */
    if (t->code_cave_va != 0x401A0000ULL ||
        (t->code_cave_bytes != 0x20000U && t->code_cave_bytes != 0x60000U) ||
        (t->code_cave_va + t->code_cave_bytes) > ZR_C200_ROM_LIMIT ||
        t->cave_mmu_executable != 1U ||
        t->cave_128k_plaintext_all_zero != 1U ||
        t->cave_128k_xref_count != 0U) {
        return ZR_C200_ERR_CAVE_UNQUALIFIED;
    }
    if (t->code_cave_bytes == 0x60000U &&
        (t->cave_384k_plaintext_all_zero != 1U || t->cave_384k_xref_count != 0U)) {
        return ZR_C200_ERR_CAVE_UNQUALIFIED;
    }

    for (int i = 0; i < 15; ++i) {
        uint64_t va = t->hook_va[i];
        if (va < ZR_C200_ROM_BASE || (va + 16ULL) > ZR_C200_ROM_LIMIT || (va & 3ULL) != 0ULL) {
            return ZR_C200_ERR_HOOK_UNMAPPED;
        }
        /* Issue 2B: A unique SHA-256 match (ZR_HOOK_UNIQUE_MATCH = 2) or instruction check (3)
         * is NOT enough; require ZR_HOOK_FUNCTION_EQUIVALENCE_CONFIRMED (4). */
        if (t->hook_evidence_status[i] != ZR_HOOK_FUNCTION_EQUIVALENCE_CONFIRMED) {
            return ZR_C200_ERR_HOOK_EVIDENCE_WEAK;
        }
        for (int j = 0; j < i; ++j) {
            if (t->hook_va[j] == va) return ZR_C200_ERR_HOOK_EVIDENCE_WEAK;
        }
    }

    /* Issue 2C: Reject any record size or pool parameter merely inferred from C1.10 or hypothetical */
    for (int i = 0; i < 12; ++i) {
        if (t->record_bytes[i] == 0U || t->record_bytes[i] > 512U) {
            return ZR_C200_ERR_PROFILE_INVALID;
        }
        if (t->record_provenance[i] < ZR_PROV_CALCULATED_FROM_C200) {
            return ZR_C200_ERR_PROVENANCE_UNPROVEN;
        }
    }
    if (t->r3d_pool_provenance < ZR_PROV_CALCULATED_FROM_C200) {
        return ZR_C200_ERR_PROVENANCE_UNPROVEN;
    }

    if ((uint64_t)t->r3d_pool_slot_bytes * t->r3d_pool_slot_count != t->r3d_pool_total_bytes ||
        (t->r3d_pool_slot_bytes % 512U) != 0U) {
        return ZR_C200_ERR_PROFILE_INVALID;
    }
    return ZR_C200_OK;
}

/*
 * Self-test for the C2.00 qualification gates:
 * Verifies that every failure mode (unqualified flag, non-zero cave, cave xrefs,
 * UNIQUE_MATCH without FUNCTION_EQUIVALENCE_CONFIRMED, and INFERRED_FROM_C110 provenance)
 * is strictly rejected.
 */
int zr_c200_harness_self_test(void) {
    static const uint32_t rec_sizes[12] = { 48, 108, 4, 4, 4, 16, 5, 24, 376, 56, 4, 2 };
    zr_c200_target_descriptors_t desc;
    memset(&desc, 0, sizeof(desc));
    strcpy(desc.member_name, "eg2210_020020.b");
    desc.main_payload_bytes      = ZR_C200_MAIN_PAYLOAD_BYTES;
    desc.crc16_xmodem_valid      = 1U;
    desc.qualified_for_c200      = 0U; /* Start unqualified */
    desc.rom_base                = ZR_C200_ROM_BASE;
    desc.code_cave_va                 = 0x401A0000ULL;
    desc.code_cave_bytes              = 0x00020000U;
    desc.cave_128k_plaintext_all_zero = 1U;
    desc.cave_384k_plaintext_all_zero = 1U;
    desc.cave_mmu_executable          = 1U;
    desc.cave_128k_xref_count         = 0U;
    desc.cave_384k_xref_count         = 0U;
    desc.r3d_pool_total_bytes         = 1086873600U;
    desc.r3d_pool_slot_bytes          = 9057280U;
    desc.r3d_pool_slot_count          = 120U;
    desc.r3d_pool_provenance          = ZR_PROV_DIRECTLY_RECOVERED_C200;

    for (int i = 0; i < 15; ++i) {
        desc.hook_va[i] = 0x41300000ULL + (uint64_t)(i * 0x100);
        desc.hook_evidence_status[i] = ZR_HOOK_FUNCTION_EQUIVALENCE_CONFIRMED;
    }
    for (int i = 0; i < 12; ++i) {
        desc.record_bytes[i] = rec_sizes[i];
        desc.record_provenance[i] = ZR_PROV_DIRECTLY_RECOVERED_C200;
    }

    /* Gate test 1: must reject when qualified_for_c200 == 0 */
    if (zr_c200_validate_target_descriptors(&desc) != ZR_C200_ERR_NOT_QUALIFIED)
        return 1;
    desc.qualified_for_c200 = 1U;

    /* Gate test 2: must reject when cave_128k_plaintext_all_zero == 0 */
    desc.cave_128k_plaintext_all_zero = 0U;
    if (zr_c200_validate_target_descriptors(&desc) != ZR_C200_ERR_CAVE_UNQUALIFIED)
        return 2;
    desc.cave_128k_plaintext_all_zero = 1U;

    /* Gate test 3: must reject when 384 KiB is requested but 384 KiB window has an xref */
    desc.code_cave_bytes = 0x00060000U;
    desc.cave_384k_xref_count = 1U;
    if (zr_c200_validate_target_descriptors(&desc) != ZR_C200_ERR_CAVE_UNQUALIFIED)
        return 3;
    desc.code_cave_bytes = 0x00020000U;
    desc.cave_384k_xref_count = 0U;

    /* Gate test 4 (Issue 2B): must reject when a hook is only UNIQUE_MATCH (2) or INSTRUCTION_VALIDATED (3) */
    desc.hook_evidence_status[3] = ZR_HOOK_UNIQUE_MATCH;
    if (zr_c200_validate_target_descriptors(&desc) != ZR_C200_ERR_HOOK_EVIDENCE_WEAK)
        return 4;
    desc.hook_evidence_status[3] = ZR_HOOK_INSTRUCTION_VALIDATED;
    if (zr_c200_validate_target_descriptors(&desc) != ZR_C200_ERR_HOOK_EVIDENCE_WEAK)
        return 5;
    desc.hook_evidence_status[3] = ZR_HOOK_FUNCTION_EQUIVALENCE_CONFIRMED;

    /* Gate test 5 (Issue 2C): must reject when any record or pool value is merely INFERRED_FROM_C110 */
    desc.record_provenance[7] = ZR_PROV_INFERRED_FROM_C110;
    if (zr_c200_validate_target_descriptors(&desc) != ZR_C200_ERR_PROVENANCE_UNPROVEN)
        return 6;
    desc.record_provenance[7] = ZR_PROV_DIRECTLY_RECOVERED_C200;

    desc.r3d_pool_provenance = ZR_PROV_INFERRED_FROM_C110;
    if (zr_c200_validate_target_descriptors(&desc) != ZR_C200_ERR_PROVENANCE_UNPROVEN)
        return 7;
    desc.r3d_pool_provenance = ZR_PROV_DIRECTLY_RECOVERED_C200;

    /* Gate test 6: passes only when all C2.00 qualification, evidence, and provenance gates hold */
    if (zr_c200_validate_target_descriptors(&desc) != ZR_C200_OK)
        return 8;

    return 0;
}
