/*
 * flash_sim.c - in-memory flash + OTP counter implementing fs_hal_t.
 */
#include "flash_sim.h"

#include <stdio.h>
#include <string.h>

static uint32_t fs_sim_slot_offset(fs_slot_t slot)
{
    return (slot == FS_SLOT_A) ? FS_SIM_SLOT_A_OFFSET : FS_SIM_SLOT_B_OFFSET;
}

/* ---- HAL callbacks --------------------------------------------------- */

static int fs_sim_flash_read(void *ctx, uint32_t offset, uint8_t *buf,
                             uint32_t len)
{
    fs_sim_t *sim = (fs_sim_t *)ctx;

    sim->flash_reads++;
    if (len > sim->largest_read) {
        sim->largest_read = len;
    }
    if (sim->fail_flash_read) {
        return -1;
    }
    /* Bounds check written without "offset + len" overflowing. */
    if (offset > FS_SIM_FLASH_SIZE || len > FS_SIM_FLASH_SIZE - offset) {
        return -1;
    }
    memcpy(buf, &sim->flash[offset], len);
    return 0;
}

static int fs_sim_min_read(void *ctx, uint32_t *min_version)
{
    fs_sim_t *sim = (fs_sim_t *)ctx;

    if (sim->fail_min_read) {
        return -1;
    }
    *min_version = sim->otp_min_version;
    return 0;
}

static int fs_sim_min_write(void *ctx, uint32_t min_version)
{
    fs_sim_t *sim = (fs_sim_t *)ctx;

    sim->last_otp_value = min_version;
    if (sim->fail_min_write) {
        return -1;
    }
    /* Like a real eFuse/OTP counter, the value can only go up. */
    if (min_version < sim->otp_min_version) {
        return -1;
    }
    sim->otp_min_version = min_version;
    sim->otp_writes++;
    sim->reads_at_otp_write = sim->flash_reads;
    return 0;
}

static void fs_sim_log(void *ctx, const char *line)
{
    fs_sim_t *sim = (fs_sim_t *)ctx;

    sim->log_lines++;
    if (sim->verbose) {
        printf("%s%s\n", sim->log_prefix ? sim->log_prefix : "", line);
    }
}

/* ---- Public helpers -------------------------------------------------- */

void fs_sim_init(fs_sim_t *sim, uint32_t min_version)
{
    memset(sim, 0, sizeof *sim);
    memset(sim->flash, FS_SIM_ERASED, sizeof sim->flash);
    sim->otp_min_version = min_version;
}

void fs_sim_erase_slot(fs_sim_t *sim, fs_slot_t slot)
{
    memset(&sim->flash[fs_sim_slot_offset(slot)], FS_SIM_ERASED,
           FS_SIM_SLOT_SIZE);
}

int fs_sim_load_slot(fs_sim_t *sim, fs_slot_t slot,
                     const uint8_t *image, uint32_t len)
{
    if (len > FS_SIM_SLOT_SIZE) {
        return -1;
    }
    fs_sim_erase_slot(sim, slot);
    memcpy(&sim->flash[fs_sim_slot_offset(slot)], image, len);
    return 0;
}

uint8_t *fs_sim_slot_ptr(fs_sim_t *sim, fs_slot_t slot)
{
    return &sim->flash[fs_sim_slot_offset(slot)];
}

void fs_sim_make_hal(fs_sim_t *sim, fs_hal_t *hal)
{
    hal->ctx = sim;
    hal->flash_read = fs_sim_flash_read;
    hal->min_version_read = fs_sim_min_read;
    hal->min_version_write = fs_sim_min_write;
    hal->log = fs_sim_log;
}

void fs_sim_make_config(fs_boot_config_t *cfg, const uint8_t *key)
{
    cfg->slot_offset[FS_SLOT_A] = FS_SIM_SLOT_A_OFFSET;
    cfg->slot_offset[FS_SLOT_B] = FS_SIM_SLOT_B_OFFSET;
    cfg->slot_size = FS_SIM_SLOT_SIZE;
    cfg->key = key;
    cfg->preferred_slot = FS_SLOT_A;
}
