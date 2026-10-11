/*
 * boot.h - device-side secure boot decision: A/B slots + anti-rollback.
 *
 * The bootloader library never touches hardware directly. Everything it
 * needs from the board goes through fs_hal_t, a small struct of function
 * pointers, so the same code runs on the host simulator and (after
 * porting, see docs/PORTING.md) on a microcontroller.
 *
 * Memory rules: no malloc, no recursion, fixed-size buffers only. The
 * payload is authenticated by streaming it through HMAC-SHA256 in
 * FS_BOOT_CHUNK_SIZE pieces, so RAM use does not grow with image size.
 *
 * Not reentrant: log lines are built in one static 128-byte buffer (to
 * keep it off the stack). Call these functions from one context at a
 * time - which is how a bootloader runs anyway.
 */
#ifndef FS_BOOT_H
#define FS_BOOT_H

#include <stdint.h>

#include "image.h"
#include "status.h"

/* Size of the stack buffer used to stream flash into the MAC. Smaller
 * saves RAM, larger means fewer flash read calls. Override at compile
 * time with -DFS_BOOT_CHUNK_SIZE=64 for very small parts. */
#ifndef FS_BOOT_CHUNK_SIZE
#define FS_BOOT_CHUNK_SIZE 256u
#endif

typedef enum {
    FS_SLOT_A = 0,
    FS_SLOT_B = 1
} fs_slot_t;

#define FS_SLOT_COUNT 2

/* What the bootloader should do next. */
typedef enum {
    FS_BOOT_SLOT_A,  /* jump to the payload in slot A */
    FS_BOOT_SLOT_B,  /* jump to the payload in slot B */
    FS_BOOT_RECOVERY /* nothing bootable: stay in recovery / update mode */
} fs_boot_action_t;

/*
 * Hardware abstraction layer. Functions return 0 on success and nonzero
 * on failure. ctx is passed back unchanged to every call (e.g. a pointer
 * to the flash driver state).
 */
typedef struct {
    void *ctx;

    /* Copy len bytes of flash starting at offset into buf. */
    int (*flash_read)(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len);

    /* Read the anti-rollback counter: the lowest firmware version this
     * device may still run. Should live in storage software cannot lower:
     * OTP / eFuse / a monotonic counter in a secure element. */
    int (*min_version_read)(void *ctx, uint32_t *min_version);

    /* Raise the anti-rollback counter. Only ever called with a value
     * strictly greater than the one read. */
    int (*min_version_write)(void *ctx, uint32_t min_version);

    /* Optional (may be NULL): receive one human-readable log line. */
    void (*log)(void *ctx, const char *line);
} fs_hal_t;

/* Static description of the flash layout and the verification key. */
typedef struct {
    uint32_t       slot_offset[FS_SLOT_COUNT]; /* flash offset of each slot */
    uint32_t       slot_size;  /* bytes per slot, header included */
    const uint8_t *key;        /* FS_IMAGE_KEY_SIZE-byte HMAC key */
    fs_slot_t      preferred_slot; /* tie-break if versions are equal */
} fs_boot_config_t;

/* Everything fs_boot_select() decided, for the caller and for logging. */
typedef struct {
    fs_boot_action_t action;
    fs_slot_t        slot;           /* booted slot (if not RECOVERY) */
    uint32_t         fw_version;     /* version of the booted image */
    uint32_t         payload_offset; /* flash offset of the first payload byte */
    uint32_t         payload_size;
    /* Verdict per slot. For the booted slot FS_OK means "authentic". A
     * slot that was never needed (because the other one booted first) is
     * FS_OK if its header looked acceptable; it was not authenticated. */
    fs_status_t      slot_status[FS_SLOT_COUNT];
    uint32_t         min_version_before; /* counter value at start */
    uint32_t         min_version_after;  /* counter value at the end */
    fs_status_t      min_version_update; /* FS_OK or FS_ERR_MIN_VERSION_WRITE */
} fs_boot_decision_t;

/*
 * Fully verify one slot without side effects: read and parse its header,
 * apply the rollback rule against min_version, then stream the payload
 * through HMAC-SHA256 and compare tags in constant time. Never writes the
 * anti-rollback counter. out_hdr (may be NULL) is written only on FS_OK.
 * Useful for an update agent that wants to check a freshly written slot.
 */
fs_status_t fs_boot_verify_slot(const fs_hal_t *hal,
                                const fs_boot_config_t *cfg,
                                fs_slot_t slot, uint32_t min_version,
                                fs_image_header_t *out_hdr);

/*
 * The boot decision:
 *   1. read the anti-rollback minimum (failure -> RECOVERY, fail closed);
 *   2. check both headers (cheap) and drop images below the minimum;
 *   3. authenticate the candidate with the highest version first (tie:
 *      cfg->preferred_slot); if it fails, fall back to the other slot;
 *   4. on success raise the minimum to the booted version - only AFTER
 *      the image has been authenticated; if nothing is valid: RECOVERY.
 * Returns the action, also stored in out->action.
 */
fs_boot_action_t fs_boot_select(const fs_hal_t *hal,
                                const fs_boot_config_t *cfg,
                                fs_boot_decision_t *out);

const char *fs_boot_action_name(fs_boot_action_t action); /* "BOOT_SLOT_A" */
const char *fs_slot_name(fs_slot_t slot);                 /* "A" or "B" */

#endif /* FS_BOOT_H */
