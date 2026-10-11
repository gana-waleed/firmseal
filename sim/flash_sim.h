/*
 * flash_sim.h - an in-memory "microcontroller" for the host.
 *
 * Backs the bootloader HAL with:
 *   - a RAM array that behaves like NOR flash (erased bytes read 0xFF),
 *     holding slot A and slot B back to back;
 *   - a simulated one-way anti-rollback counter (think eFuse / OTP):
 *     it can be raised but the "hardware" refuses to lower it;
 *   - counters and fault-injection switches used by the tests.
 *
 * Host-only code: uses the C library freely.
 */
#ifndef FS_FLASH_SIM_H
#define FS_FLASH_SIM_H

#include <stdint.h>

#include "boot.h"

#define FS_SIM_SLOT_SIZE     (16u * 1024u) /* 16 KiB per slot */
#define FS_SIM_SLOT_A_OFFSET 0u
#define FS_SIM_SLOT_B_OFFSET FS_SIM_SLOT_SIZE
#define FS_SIM_FLASH_SIZE    (2u * FS_SIM_SLOT_SIZE)
#define FS_SIM_ERASED        0xFFu

typedef struct {
    uint8_t  flash[FS_SIM_FLASH_SIZE];
    uint32_t otp_min_version; /* simulated monotonic counter */

    /* Statistics, so tests and the demo can show what the HAL saw. */
    unsigned otp_writes;          /* successful counter writes */
    unsigned flash_reads;         /* number of flash_read calls */
    uint32_t largest_read;        /* biggest single read (proves streaming) */
    unsigned reads_at_otp_write;  /* flash_reads when the counter was raised */
    uint32_t last_otp_value;      /* value passed to the last write attempt */

    /* Fault injection: when nonzero the matching HAL call fails. */
    int fail_flash_read;
    int fail_min_read;
    int fail_min_write;

    /* Logging: print boot log lines to stdout when verbose is nonzero. */
    int         verbose;
    const char *log_prefix;
    unsigned    log_lines;
} fs_sim_t;

/* Erase all flash, set the counter, clear statistics and fault switches. */
void fs_sim_init(fs_sim_t *sim, uint32_t min_version);

/* Erase a slot and program an image into it. Returns 0, or -1 if the
 * image does not fit. */
int fs_sim_load_slot(fs_sim_t *sim, fs_slot_t slot,
                     const uint8_t *image, uint32_t len);

/* Erase a slot (all bytes 0xFF). */
void fs_sim_erase_slot(fs_sim_t *sim, fs_slot_t slot);

/* Direct pointer to a slot's bytes, used to simulate tampering. */
uint8_t *fs_sim_slot_ptr(fs_sim_t *sim, fs_slot_t slot);

/* Fill in a HAL whose functions operate on this simulator. */
void fs_sim_make_hal(fs_sim_t *sim, fs_hal_t *hal);

/* Fill in a boot configuration matching the simulated flash layout. */
void fs_sim_make_config(fs_boot_config_t *cfg, const uint8_t *key);

#endif /* FS_FLASH_SIM_H */
