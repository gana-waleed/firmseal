/*
 * boot.c - A/B slot selection with authentication and anti-rollback.
 *
 * Device-side rules followed in this file:
 *  - no dynamic allocation: buffers are fixed-size locals or statics;
 *  - no libc beyond <stdint.h>/<stddef.h>: no printf, no memcpy, so it
 *    builds for bare-metal targets without a C library;
 *  - all hardware access goes through the fs_hal_t function pointers;
 *  - fail closed: any doubt (I/O error, bad header, bad tag, unreadable
 *    rollback counter) means "do not boot this".
 */
#include "boot.h"
#include "crypto/ct.h"
#include "crypto/hmac_sha256.h"

/* =====================================================================
 * Logging without printf
 *
 * printf-style formatting can cost several kilobytes of flash on a
 * microcontroller. All we need is text and unsigned numbers, so a tiny
 * append-only formatter builds one line at a time and silently truncates
 * instead of overflowing.
 *
 * The line buffer is STATIC rather than a local variable. The deepest
 * call chain (select -> authenticate -> SHA-256) already holds the chunk
 * buffer and the HMAC state on the stack; a 128-byte local in each logging
 * caller would raise peak stack use for no benefit. A bootloader runs
 * single-threaded before any OS, so one shared buffer is safe. Trade-off:
 * the fs_boot_* functions are not reentrant (see boot.h).
 * ===================================================================== */

#define FS_LOG_LINE_MAX 128u

static char     fs_log_line[FS_LOG_LINE_MAX];
static unsigned fs_log_len;

static void fs_log_begin(void)
{
    fs_log_len = 0;
    fs_log_line[0] = '\0';
}

static void fs_log_char(char c)
{
    if (fs_log_len < FS_LOG_LINE_MAX - 1u) { /* keep room for the '\0' */
        fs_log_line[fs_log_len] = c;
        fs_log_len++;
        fs_log_line[fs_log_len] = '\0';
    }
}

static void fs_log_str(const char *s)
{
    while (*s != '\0') {
        fs_log_char(*s);
        s++;
    }
}

static void fs_log_u32(uint32_t value)
{
    char digits[10]; /* 4294967295 has 10 digits */
    unsigned n = 0;

    /* Produce digits least significant first, then emit them reversed. */
    do {
        digits[n] = (char)('0' + (char)(value % 10u));
        n++;
        value /= 10u;
    } while (value != 0u);

    while (n > 0u) {
        n--;
        fs_log_char(digits[n]);
    }
}

/* Appends "slot A: " */
static void fs_log_slot(fs_slot_t slot)
{
    fs_log_str("slot ");
    fs_log_str(fs_slot_name(slot));
    fs_log_str(": ");
}

/* Appends "FS_ERR_X (short description)" */
static void fs_log_status(fs_status_t status)
{
    fs_log_str(fs_status_name(status));
    fs_log_str(" (");
    fs_log_str(fs_status_describe(status));
    fs_log_char(')');
}

/* Hand the finished line to the board's log function, if it has one. */
static void fs_log_end(const fs_hal_t *hal)
{
    if (hal->log != NULL) {
        hal->log(hal->ctx, fs_log_line);
    }
}

/* Shortcut for a line that is just fixed text. */
static void fs_log_text(const fs_hal_t *hal, const char *text)
{
    fs_log_begin();
    fs_log_str(text);
    fs_log_end(hal);
}

/* "slot A: REJECTED <stage>: FS_ERR_X (description)" */
static void fs_log_rejected(const fs_hal_t *hal, fs_slot_t slot,
                            const char *stage, fs_status_t status)
{
    fs_log_begin();
    fs_log_slot(slot);
    fs_log_str("REJECTED ");
    fs_log_str(stage);
    fs_log_str(": ");
    fs_log_status(status);
    fs_log_end(hal);
}

/* =====================================================================
 * Small helpers
 * ===================================================================== */

const char *fs_slot_name(fs_slot_t slot)
{
    switch (slot) {
    case FS_SLOT_A: return "A";
    case FS_SLOT_B: return "B";
    }
    return "?";
}

const char *fs_boot_action_name(fs_boot_action_t action)
{
    switch (action) {
    case FS_BOOT_SLOT_A:   return "BOOT_SLOT_A";
    case FS_BOOT_SLOT_B:   return "BOOT_SLOT_B";
    case FS_BOOT_RECOVERY: return "RECOVERY";
    }
    return "UNKNOWN_ACTION";
}

static fs_slot_t fs_other_slot(fs_slot_t slot)
{
    return (slot == FS_SLOT_A) ? FS_SLOT_B : FS_SLOT_A;
}

static int fs_slot_valid(fs_slot_t slot)
{
    return slot == FS_SLOT_A || slot == FS_SLOT_B;
}

/* Reject impossible configurations up front, so later code can rely on
 * them (e.g. slot_size >= header size means slot_size - 64 cannot wrap). */
static int fs_boot_config_ok(const fs_hal_t *hal, const fs_boot_config_t *cfg)
{
    uint32_t a, b, distance;

    if (hal == NULL || cfg == NULL || cfg->key == NULL) {
        return 0;
    }
    if (hal->flash_read == NULL || hal->min_version_read == NULL ||
        hal->min_version_write == NULL) {
        return 0;
    }
    if (cfg->slot_size < FS_IMAGE_HEADER_SIZE ||
        !fs_slot_valid(cfg->preferred_slot)) {
        return 0;
    }

    a = cfg->slot_offset[FS_SLOT_A];
    b = cfg->slot_offset[FS_SLOT_B];
    /* Each slot must fit in the 32-bit address space, so that
     * "offset + position" below can never wrap around... */
    if (a > UINT32_MAX - cfg->slot_size || b > UINT32_MAX - cfg->slot_size) {
        return 0;
    }
    /* ...and the slots must not overlap, or "two copies" would be one. */
    distance = (a > b) ? (a - b) : (b - a);
    if (distance < cfg->slot_size) {
        return 0;
    }
    return 1;
}

/* =====================================================================
 * Verification steps
 * ===================================================================== */

/* Per-slot working state while deciding. */
typedef struct {
    uint8_t           raw[FS_IMAGE_HEADER_SIZE]; /* header bytes as read */
    fs_image_header_t hdr;                       /* parsed copy */
    fs_status_t       status;                    /* verdict so far */
} fs_slot_state_t;

/*
 * Step 1 (cheap): read the 64-byte header, validate it, apply the
 * rollback rule. The raw bytes are kept so the MAC later covers exactly
 * the bytes we made decisions on - not a second read that could differ.
 */
static fs_status_t fs_boot_check_header(const fs_hal_t *hal,
                                        const fs_boot_config_t *cfg,
                                        fs_slot_t slot, uint32_t min_version,
                                        fs_slot_state_t *st)
{
    /* Cannot wrap: fs_boot_config_ok() ensured slot_size >= header. */
    uint32_t max_payload = cfg->slot_size - FS_IMAGE_HEADER_SIZE;

    if (hal->flash_read(hal->ctx, cfg->slot_offset[slot], st->raw,
                        FS_IMAGE_HEADER_SIZE) != 0) {
        st->status = FS_ERR_FLASH_READ;
    } else {
        st->status = fs_image_parse_header(st->raw, max_payload, &st->hdr);
    }
    if (st->status != FS_OK) {
        fs_log_rejected(hal, slot, "at header check", st->status);
        return st->status;
    }

    fs_log_begin();
    fs_log_slot(slot);
    fs_log_str("header OK, version ");
    fs_log_u32(st->hdr.fw_version);
    fs_log_str(", payload ");
    fs_log_u32(st->hdr.payload_size);
    fs_log_str(" bytes");
    fs_log_end(hal);

    /* Rollback check BEFORE the expensive MAC: an image older than the
     * minimum is refused whether or not it is authentic. The version is
     * not authenticated yet, but here it can only cause a REJECTION, never
     * an acceptance, so trusting it this far is safe. */
    if (st->hdr.fw_version < min_version) {
        st->status = FS_ERR_ROLLBACK;
        fs_log_begin();
        fs_log_slot(slot);
        fs_log_str("REJECTED: version ");
        fs_log_u32(st->hdr.fw_version);
        fs_log_str(" < minimum ");
        fs_log_u32(min_version);
        fs_log_str(": ");
        fs_log_str(fs_status_name(FS_ERR_ROLLBACK));
        fs_log_end(hal);
    }
    return st->status;
}

/*
 * Step 2 (expensive): authenticate. MAC input = header bytes 0..31
 * (everything except the tag) followed by the payload, which is streamed
 * from flash through a small stack buffer.
 */
static fs_status_t fs_boot_authenticate(const fs_hal_t *hal,
                                        const fs_boot_config_t *cfg,
                                        fs_slot_t slot,
                                        const fs_slot_state_t *st)
{
    uint8_t chunk[FS_BOOT_CHUNK_SIZE];
    uint8_t computed[FS_IMAGE_TAG_SIZE];
    fs_hmac_sha256_ctx_t mac;
    uint32_t offset = cfg->slot_offset[slot] + FS_IMAGE_HEADER_SIZE;
    uint32_t remaining = st->hdr.payload_size;
    fs_status_t status = FS_OK;

    fs_log_begin();
    fs_log_slot(slot);
    fs_log_str("verifying HMAC-SHA256 over 32 header + ");
    fs_log_u32(remaining);
    fs_log_str(" payload bytes, ");
    fs_log_u32(FS_BOOT_CHUNK_SIZE);
    fs_log_str("-byte chunks");
    fs_log_end(hal);

    fs_hmac_sha256_init(&mac, cfg->key, FS_IMAGE_KEY_SIZE);
    fs_hmac_sha256_update(&mac, st->raw, FS_IMAGE_OFF_TAG);

    while (remaining > 0u) {
        uint32_t n = (remaining < FS_BOOT_CHUNK_SIZE) ? remaining
                                                      : FS_BOOT_CHUNK_SIZE;
        if (hal->flash_read(hal->ctx, offset, chunk, n) != 0) {
            status = FS_ERR_FLASH_READ;
            break;
        }
        fs_hmac_sha256_update(&mac, chunk, n);
        offset += n;
        remaining -= n;
    }

    if (status == FS_OK) {
        fs_hmac_sha256_final(&mac, computed);
        if (!fs_ct_equal(computed, st->hdr.tag, FS_IMAGE_TAG_SIZE)) {
            status = FS_ERR_AUTH_FAILED;
        }
    }

    /* Wipe key-derived state. Also, on failure 'computed' is the CORRECT
     * tag for the attacker's image: leaking it (say, through a later
     * memory disclosure bug in the application) would hand them a valid
     * forgery. */
    fs_secure_zero(&mac, sizeof mac);
    fs_secure_zero(computed, sizeof computed);

    if (status == FS_OK) {
        fs_log_begin();
        fs_log_slot(slot);
        fs_log_str("tag OK - image is authentic");
        fs_log_end(hal);
    } else {
        fs_log_rejected(hal, slot, "at authentication", status);
    }
    return status;
}

/* Which slot to authenticate first: the acceptable one with the highest
 * claimed version; on a tie (or if neither is acceptable) the preferred
 * slot. Claimed versions are unauthenticated, but they only decide the
 * ORDER of checks - nothing boots until its tag verifies. */
static fs_slot_t fs_boot_first_choice(const fs_slot_state_t st[FS_SLOT_COUNT],
                                      fs_slot_t preferred)
{
    int a_ok = (st[FS_SLOT_A].status == FS_OK);
    int b_ok = (st[FS_SLOT_B].status == FS_OK);

    if (a_ok && !b_ok) {
        return FS_SLOT_A;
    }
    if (b_ok && !a_ok) {
        return FS_SLOT_B;
    }
    if (a_ok && b_ok) {
        if (st[FS_SLOT_A].hdr.fw_version > st[FS_SLOT_B].hdr.fw_version) {
            return FS_SLOT_A;
        }
        if (st[FS_SLOT_B].hdr.fw_version > st[FS_SLOT_A].hdr.fw_version) {
            return FS_SLOT_B;
        }
    }
    return preferred;
}

/*
 * Step 3: commit to an authenticated image and raise the rollback counter.
 */
static void fs_boot_accept(const fs_hal_t *hal, const fs_boot_config_t *cfg,
                           fs_slot_t slot, const fs_image_header_t *hdr,
                           fs_boot_decision_t *out)
{
    uint32_t readback = 0;

    out->action = (slot == FS_SLOT_A) ? FS_BOOT_SLOT_A : FS_BOOT_SLOT_B;
    out->slot = slot;
    out->fw_version = hdr->fw_version;
    out->payload_offset = cfg->slot_offset[slot] + FS_IMAGE_HEADER_SIZE;
    out->payload_size = hdr->payload_size;

    fs_log_begin();
    fs_log_str("decision: ");
    fs_log_str(fs_boot_action_name(out->action));
    fs_log_str(" (version ");
    fs_log_u32(hdr->fw_version);
    fs_log_char(')');
    fs_log_end(hal);

    /* Anti-rollback. This happens only now, AFTER authentication. If we
     * raised the counter from an unauthenticated header, anyone able to
     * write flash could set it to 0xFFFFFFFF and every genuine image would
     * be "too old" forever. Equal versions need no write (OTP / eFuse
     * writes are slow and limited in number). */
    if (hdr->fw_version <= out->min_version_before) {
        fs_log_begin();
        fs_log_str("anti-rollback: minimum version unchanged at ");
        fs_log_u32(out->min_version_before);
        fs_log_end(hal);
        return;
    }

    /* Write, then read back: never assume a write to OTP worked. */
    if (hal->min_version_write(hal->ctx, hdr->fw_version) == 0 &&
        hal->min_version_read(hal->ctx, &readback) == 0 &&
        readback >= hdr->fw_version) {
        out->min_version_after = readback;
        fs_log_begin();
        fs_log_str("anti-rollback: minimum version raised ");
        fs_log_u32(out->min_version_before);
        fs_log_str(" -> ");
        fs_log_u32(readback);
        fs_log_end(hal);
    } else {
        /* Still boot: the image is authentic and not older than the
         * minimum, so running it is safe. Only FUTURE rollback protection
         * is weaker until a later boot manages to raise the counter. */
        out->min_version_update = FS_ERR_MIN_VERSION_WRITE;
        fs_log_text(hal, "WARNING: could not raise the anti-rollback "
                         "minimum; booting the authentic image anyway");
    }
}

/* Authenticate one slot if its header was acceptable; accept it if the
 * tag is valid. Returns 1 if the slot was booted. */
static int fs_boot_try_slot(const fs_hal_t *hal, const fs_boot_config_t *cfg,
                            fs_slot_t slot, fs_slot_state_t st[FS_SLOT_COUNT],
                            fs_boot_decision_t *out)
{
    if (st[slot].status != FS_OK) {
        return 0; /* already rejected (and logged) at the header check */
    }
    st[slot].status = fs_boot_authenticate(hal, cfg, slot, &st[slot]);
    out->slot_status[slot] = st[slot].status;
    if (st[slot].status != FS_OK) {
        return 0;
    }
    fs_boot_accept(hal, cfg, slot, &st[slot].hdr, out);
    return 1;
}

/* =====================================================================
 * Public API
 * ===================================================================== */

fs_status_t fs_boot_verify_slot(const fs_hal_t *hal,
                                const fs_boot_config_t *cfg,
                                fs_slot_t slot, uint32_t min_version,
                                fs_image_header_t *out_hdr)
{
    fs_slot_state_t st;

    if (!fs_boot_config_ok(hal, cfg) || !fs_slot_valid(slot)) {
        return FS_ERR_INVALID_ARG;
    }
    if (fs_boot_check_header(hal, cfg, slot, min_version, &st) == FS_OK) {
        st.status = fs_boot_authenticate(hal, cfg, slot, &st);
    }
    if (st.status == FS_OK && out_hdr != NULL) {
        *out_hdr = st.hdr;
    }
    return st.status;
}

fs_boot_action_t fs_boot_select(const fs_hal_t *hal,
                                const fs_boot_config_t *cfg,
                                fs_boot_decision_t *out)
{
    fs_slot_state_t st[FS_SLOT_COUNT];
    uint32_t min_version = 0;
    fs_slot_t first;
    fs_slot_t second;
    unsigned i;

    if (out == NULL) {
        return FS_BOOT_RECOVERY;
    }

    /* Start from a "nothing bootable" decision and improve on it. */
    out->action = FS_BOOT_RECOVERY;
    out->slot = FS_SLOT_A;
    out->fw_version = 0;
    out->payload_offset = 0;
    out->payload_size = 0;
    out->min_version_before = 0;
    out->min_version_after = 0;
    out->min_version_update = FS_OK;
    for (i = 0; i < FS_SLOT_COUNT; i++) {
        out->slot_status[i] = FS_ERR_INVALID_ARG;
    }

    if (!fs_boot_config_ok(hal, cfg)) {
        if (hal != NULL) {
            fs_log_text(hal, "invalid boot configuration -> RECOVERY");
        }
        return FS_BOOT_RECOVERY;
    }

    /* Without the minimum version we cannot enforce anti-rollback, so we
     * refuse to boot anything at all (fail closed). */
    if (hal->min_version_read(hal->ctx, &min_version) != 0) {
        out->slot_status[FS_SLOT_A] = FS_ERR_MIN_VERSION_READ;
        out->slot_status[FS_SLOT_B] = FS_ERR_MIN_VERSION_READ;
        fs_log_text(hal, "cannot read anti-rollback counter -> RECOVERY "
                         "(fail closed)");
        return FS_BOOT_RECOVERY;
    }
    out->min_version_before = min_version;
    out->min_version_after = min_version;
    fs_log_begin();
    fs_log_str("anti-rollback counter: minimum allowed version = ");
    fs_log_u32(min_version);
    fs_log_end(hal);

    /* Phase 1: cheap header checks on both slots. */
    for (i = 0; i < FS_SLOT_COUNT; i++) {
        out->slot_status[i] =
            fs_boot_check_header(hal, cfg, (fs_slot_t)i, min_version, &st[i]);
    }

    /* Phase 2: authenticate the best candidate; fall back to the other. */
    first = fs_boot_first_choice(st, cfg->preferred_slot);
    second = fs_other_slot(first);

    if (fs_boot_try_slot(hal, cfg, first, st, out)) {
        return out->action;
    }
    if (st[second].status == FS_OK) {
        fs_log_begin();
        fs_log_str("falling back to slot ");
        fs_log_str(fs_slot_name(second));
        fs_log_end(hal);
    }
    if (fs_boot_try_slot(hal, cfg, second, st, out)) {
        return out->action;
    }

    /* Phase 3: nothing is bootable. The rollback counter is untouched. */
    fs_log_text(hal, "no valid image in either slot -> RECOVERY");
    return FS_BOOT_RECOVERY;
}
