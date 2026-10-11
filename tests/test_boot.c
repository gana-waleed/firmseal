/*
 * test_boot.c - bootloader decisions on the flash simulator:
 * A/B selection, fallback, recovery, anti-rollback, HAL failures.
 */
#include <string.h>

#include "boot.h"
#include "flash_sim.h"
#include "harness.h"
#include "image.h"

static fs_sim_t           g_sim;
static fs_hal_t           g_hal;
static fs_boot_config_t   g_cfg;
static fs_boot_decision_t g_dec;
static uint8_t g_key[FS_IMAGE_KEY_SIZE];
static uint8_t g_attacker_key[FS_IMAGE_KEY_SIZE];
static uint8_t g_payload[FS_SIM_SLOT_SIZE];
static uint8_t g_img[FS_SIM_SLOT_SIZE];

/* Fresh device: erased flash, rollback counter = min_version. */
static void setup(uint32_t min_version)
{
    fs_test_fill(g_key, sizeof g_key, 0x1111);
    fs_test_fill(g_attacker_key, sizeof g_attacker_key, 0x6666);
    fs_sim_init(&g_sim, min_version);
    fs_sim_make_hal(&g_sim, &g_hal);
    fs_sim_make_config(&g_cfg, g_key);
}

/* Sign a payload with `key` and program it into `slot`. */
static void put_image(fs_slot_t slot, const uint8_t *key, uint32_t version,
                      uint32_t payload_len)
{
    size_t len = 0;

    fs_test_fill(g_payload, payload_len, version * 31u + 5u);
    FS_CHECK_STATUS(fs_image_sign(key, version, g_payload, payload_len,
                                  g_img, sizeof g_img, &len), FS_OK);
    FS_CHECK(fs_sim_load_slot(&g_sim, slot, g_img, (uint32_t)len) == 0);
}

static fs_boot_action_t boot(void)
{
    return fs_boot_select(&g_hal, &g_cfg, &g_dec);
}

static void test_single_valid_slot_boots(void)
{
    setup(0);
    put_image(FS_SLOT_A, g_key, 1, 1500);

    FS_CHECK(boot() == FS_BOOT_SLOT_A);
    FS_CHECK(g_dec.action == FS_BOOT_SLOT_A);
    FS_CHECK(g_dec.slot == FS_SLOT_A);
    FS_CHECK(g_dec.fw_version == 1u);
    FS_CHECK(g_dec.payload_offset ==
             FS_SIM_SLOT_A_OFFSET + FS_IMAGE_HEADER_SIZE);
    FS_CHECK(g_dec.payload_size == 1500u);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_A], FS_OK);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_B], FS_ERR_BAD_MAGIC);
    FS_CHECK(g_sim.otp_min_version == 1u);
    FS_CHECK(g_sim.log_lines > 0u);
}

static void test_highest_version_wins(void)
{
    setup(0);
    put_image(FS_SLOT_A, g_key, 3, 800);
    put_image(FS_SLOT_B, g_key, 5, 900);
    FS_CHECK(boot() == FS_BOOT_SLOT_B);
    FS_CHECK(g_dec.fw_version == 5u);
    FS_CHECK(g_dec.payload_offset ==
             FS_SIM_SLOT_B_OFFSET + FS_IMAGE_HEADER_SIZE);

    setup(0);
    put_image(FS_SLOT_A, g_key, 8, 800);
    put_image(FS_SLOT_B, g_key, 7, 900);
    FS_CHECK(boot() == FS_BOOT_SLOT_A);
    FS_CHECK(g_dec.fw_version == 8u);
}

static void test_tie_uses_preferred_slot(void)
{
    setup(0);
    put_image(FS_SLOT_A, g_key, 4, 300);
    put_image(FS_SLOT_B, g_key, 4, 400);
    g_cfg.preferred_slot = FS_SLOT_B;
    FS_CHECK(boot() == FS_BOOT_SLOT_B);
    g_cfg.preferred_slot = FS_SLOT_A;
    FS_CHECK(boot() == FS_BOOT_SLOT_A);
}

/* An authentic but old image is refused; with nothing else -> RECOVERY. */
static void test_rollback_rejected(void)
{
    fs_image_header_t hdr;

    setup(5);
    put_image(FS_SLOT_A, g_key, 4, 600);
    FS_CHECK(boot() == FS_BOOT_RECOVERY);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_A], FS_ERR_ROLLBACK);
    FS_CHECK(g_sim.otp_min_version == 5u);
    FS_CHECK(g_sim.otp_writes == 0u);

    /* Same image is genuine: it passes when the minimum allows it. */
    FS_CHECK_STATUS(fs_boot_verify_slot(&g_hal, &g_cfg, FS_SLOT_A, 4, &hdr),
                    FS_OK);
    FS_CHECK(hdr.fw_version == 4u);
    FS_CHECK_STATUS(fs_boot_verify_slot(&g_hal, &g_cfg, FS_SLOT_A, 5, NULL),
                    FS_ERR_ROLLBACK);
}

/* Old image in A is skipped in favour of the current one in B. */
static void test_rollback_skipped_when_current_exists(void)
{
    setup(3);
    put_image(FS_SLOT_A, g_key, 2, 600);
    put_image(FS_SLOT_B, g_key, 3, 600);
    FS_CHECK(boot() == FS_BOOT_SLOT_B);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_A], FS_ERR_ROLLBACK);
}

/* Downgrade attack: corrupt the current image so the bootloader would
 * "fall back" to a planted old one. Anti-rollback must still refuse. */
static void test_fallback_is_not_a_downgrade_path(void)
{
    setup(3);
    put_image(FS_SLOT_A, g_key, 2, 600);
    put_image(FS_SLOT_B, g_key, 3, 600);
    fs_sim_slot_ptr(&g_sim, FS_SLOT_B)[FS_IMAGE_HEADER_SIZE + 10u] ^= 0x04;
    FS_CHECK(boot() == FS_BOOT_RECOVERY);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_A], FS_ERR_ROLLBACK);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_B], FS_ERR_AUTH_FAILED);
    FS_CHECK(g_sim.otp_min_version == 3u);
}

static void test_version_equal_to_minimum_boots_without_write(void)
{
    setup(4);
    put_image(FS_SLOT_A, g_key, 4, 600);
    FS_CHECK(boot() == FS_BOOT_SLOT_A);
    FS_CHECK(g_sim.otp_writes == 0u); /* no pointless OTP write */
    FS_CHECK(g_dec.min_version_after == 4u);
}

static void test_fallback_when_preferred_tampered(void)
{
    setup(1);
    put_image(FS_SLOT_A, g_key, 6, 2000);
    put_image(FS_SLOT_B, g_key, 5, 2000);
    fs_sim_slot_ptr(&g_sim, FS_SLOT_A)[FS_IMAGE_HEADER_SIZE + 1999u] ^= 0x80;

    FS_CHECK(boot() == FS_BOOT_SLOT_B);
    FS_CHECK(g_dec.fw_version == 5u);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_A], FS_ERR_AUTH_FAILED);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_B], FS_OK);
    FS_CHECK(g_sim.otp_min_version == 5u);
}

static void test_fallback_when_header_corrupt(void)
{
    setup(0);
    put_image(FS_SLOT_A, g_key, 6, 500);
    put_image(FS_SLOT_B, g_key, 5, 500);
    fs_sim_slot_ptr(&g_sim, FS_SLOT_A)[0] = 'X';

    FS_CHECK(boot() == FS_BOOT_SLOT_B);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_A], FS_ERR_BAD_MAGIC);
}

/* An attacker-signed image claiming a huge version must neither boot nor
 * move the rollback counter. */
static void test_wrong_key_rejected_and_counter_untouched(void)
{
    setup(2);
    put_image(FS_SLOT_A, g_attacker_key, 0x7fffffffu, 700);
    FS_CHECK(boot() == FS_BOOT_RECOVERY);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_A], FS_ERR_AUTH_FAILED);
    FS_CHECK(g_sim.otp_min_version == 2u);
    FS_CHECK(g_sim.otp_writes == 0u);

    put_image(FS_SLOT_B, g_key, 3, 700);
    FS_CHECK(boot() == FS_BOOT_SLOT_B);
    FS_CHECK(g_sim.otp_min_version == 3u); /* raised to 3, not 0x7fffffff */
}

static void test_recovery_when_both_bad(void)
{
    setup(1);
    put_image(FS_SLOT_A, g_key, 2, 1000);
    fs_sim_slot_ptr(&g_sim, FS_SLOT_A)[FS_IMAGE_HEADER_SIZE] ^= 0x01;

    FS_CHECK(boot() == FS_BOOT_RECOVERY);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_A], FS_ERR_AUTH_FAILED);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_B], FS_ERR_BAD_MAGIC);
    FS_CHECK(g_sim.otp_writes == 0u);
    FS_CHECK(g_dec.min_version_after == 1u);

    /* Completely empty device. */
    setup(0);
    FS_CHECK(boot() == FS_BOOT_RECOVERY);
}

/* The counter is written exactly once, AFTER the whole payload has been
 * read and authenticated, and never on any failure path. */
static void test_min_version_raised_only_after_success(void)
{
    const uint32_t payload_len = 3000;
    const unsigned chunks =
        (payload_len + FS_BOOT_CHUNK_SIZE - 1u) / FS_BOOT_CHUNK_SIZE;

    setup(1);
    put_image(FS_SLOT_A, g_key, 7, payload_len);
    FS_CHECK(boot() == FS_BOOT_SLOT_A);
    FS_CHECK(g_sim.otp_writes == 1u);
    FS_CHECK(g_sim.last_otp_value == 7u);
    /* 2 header reads + every payload chunk happened before the write. */
    FS_CHECK(g_sim.reads_at_otp_write == 2u + chunks);
    FS_CHECK(g_sim.flash_reads == 2u + chunks);
    FS_CHECK(g_dec.min_version_before == 1u);
    FS_CHECK(g_dec.min_version_after == 7u);
    FS_CHECK_STATUS(g_dec.min_version_update, FS_OK);

    /* Failure path: the same image tampered -> no write at all. */
    setup(1);
    put_image(FS_SLOT_A, g_key, 7, payload_len);
    fs_sim_slot_ptr(&g_sim, FS_SLOT_A)[100] ^= 0x10;
    FS_CHECK(boot() == FS_BOOT_RECOVERY);
    FS_CHECK(g_sim.otp_writes == 0u);
    FS_CHECK(g_sim.otp_min_version == 1u);
}

static void test_verify_slot_has_no_side_effects(void)
{
    setup(1);
    put_image(FS_SLOT_A, g_key, 9, 500);
    FS_CHECK_STATUS(fs_boot_verify_slot(&g_hal, &g_cfg, FS_SLOT_A, 1, NULL),
                    FS_OK);
    FS_CHECK(g_sim.otp_writes == 0u);
    FS_CHECK(g_sim.otp_min_version == 1u);
}

static void test_min_read_failure_fails_closed(void)
{
    setup(0);
    put_image(FS_SLOT_A, g_key, 1, 500);
    g_sim.fail_min_read = 1;
    FS_CHECK(boot() == FS_BOOT_RECOVERY);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_A], FS_ERR_MIN_VERSION_READ);
    FS_CHECK(g_sim.flash_reads == 0u); /* gave up before touching flash */
}

static void test_min_write_failure_still_boots(void)
{
    setup(1);
    put_image(FS_SLOT_A, g_key, 2, 500);
    g_sim.fail_min_write = 1;
    FS_CHECK(boot() == FS_BOOT_SLOT_A);
    FS_CHECK_STATUS(g_dec.min_version_update, FS_ERR_MIN_VERSION_WRITE);
    FS_CHECK(g_dec.min_version_after == 1u);
    FS_CHECK(g_sim.otp_min_version == 1u);
}

static void test_flash_read_failure_rejects(void)
{
    setup(0);
    put_image(FS_SLOT_A, g_key, 1, 500);
    g_sim.fail_flash_read = 1;
    FS_CHECK(boot() == FS_BOOT_RECOVERY);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_A], FS_ERR_FLASH_READ);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_B], FS_ERR_FLASH_READ);
}

/* RAM use must not depend on image size: no read larger than the chunk. */
static void test_payload_streamed_in_chunks(void)
{
    const uint32_t payload_len = 10000;

    setup(0);
    put_image(FS_SLOT_A, g_key, 1, payload_len);
    FS_CHECK(boot() == FS_BOOT_SLOT_A);
    FS_CHECK(g_sim.largest_read == FS_BOOT_CHUNK_SIZE);
    FS_CHECK(g_sim.flash_reads ==
             2u + (payload_len + FS_BOOT_CHUNK_SIZE - 1u) /
                      FS_BOOT_CHUNK_SIZE);
}

static void test_slot_size_limits(void)
{
    const uint32_t max_payload = FS_SIM_SLOT_SIZE - FS_IMAGE_HEADER_SIZE;
    uint8_t *slot_a;

    /* An image that fills the slot exactly is fine. */
    setup(0);
    put_image(FS_SLOT_A, g_key, 1, max_payload);
    FS_CHECK(boot() == FS_BOOT_SLOT_A);

    /* One byte more than fits: refused at the header check, even though
     * the header is correctly signed. */
    slot_a = fs_sim_slot_ptr(&g_sim, FS_SLOT_A);
    slot_a[FS_IMAGE_OFF_PAYLOAD_SIZE] =
        (uint8_t)((max_payload + 1u) & 0xffu);
    slot_a[FS_IMAGE_OFF_PAYLOAD_SIZE + 1u] =
        (uint8_t)((max_payload + 1u) >> 8);
    fs_image_compute_tag(g_key, slot_a, &slot_a[FS_IMAGE_HEADER_SIZE],
                         max_payload, &slot_a[FS_IMAGE_OFF_TAG]);
    FS_CHECK_STATUS(fs_boot_verify_slot(&g_hal, &g_cfg, FS_SLOT_A, 0, NULL),
                    FS_ERR_SIZE_TOO_LARGE);
}

static void test_invalid_configuration(void)
{
    fs_boot_config_t bad;

    setup(0);
    put_image(FS_SLOT_A, g_key, 1, 100);

    bad = g_cfg;
    bad.key = NULL;
    FS_CHECK(fs_boot_select(&g_hal, &bad, &g_dec) == FS_BOOT_RECOVERY);
    FS_CHECK_STATUS(g_dec.slot_status[FS_SLOT_A], FS_ERR_INVALID_ARG);

    bad = g_cfg;
    bad.slot_size = FS_IMAGE_HEADER_SIZE - 1u;
    FS_CHECK(fs_boot_select(&g_hal, &bad, &g_dec) == FS_BOOT_RECOVERY);

    bad = g_cfg; /* overlapping slots */
    bad.slot_offset[FS_SLOT_B] = bad.slot_offset[FS_SLOT_A] + 100u;
    FS_CHECK(fs_boot_select(&g_hal, &bad, &g_dec) == FS_BOOT_RECOVERY);

    bad = g_cfg; /* slot would extend past 4 GiB */
    bad.slot_offset[FS_SLOT_B] = 0xffffff00u;
    FS_CHECK(fs_boot_select(&g_hal, &bad, &g_dec) == FS_BOOT_RECOVERY);

    bad = g_cfg;
    bad.preferred_slot = (fs_slot_t)7;
    FS_CHECK(fs_boot_select(&g_hal, &bad, &g_dec) == FS_BOOT_RECOVERY);

    g_hal.min_version_write = NULL;
    FS_CHECK(fs_boot_select(&g_hal, &g_cfg, &g_dec) == FS_BOOT_RECOVERY);
    FS_CHECK(fs_boot_select(NULL, &g_cfg, &g_dec) == FS_BOOT_RECOVERY);
    FS_CHECK(fs_boot_select(&g_hal, NULL, &g_dec) == FS_BOOT_RECOVERY);
    FS_CHECK(fs_boot_select(&g_hal, &g_cfg, NULL) == FS_BOOT_RECOVERY);
    FS_CHECK_STATUS(fs_boot_verify_slot(&g_hal, &g_cfg, FS_SLOT_A, 0, NULL),
                    FS_ERR_INVALID_ARG);
    FS_CHECK(g_sim.otp_writes == 0u);
}

static void test_action_names(void)
{
    FS_CHECK(strcmp(fs_boot_action_name(FS_BOOT_SLOT_A), "BOOT_SLOT_A") == 0);
    FS_CHECK(strcmp(fs_boot_action_name(FS_BOOT_SLOT_B), "BOOT_SLOT_B") == 0);
    FS_CHECK(strcmp(fs_boot_action_name(FS_BOOT_RECOVERY), "RECOVERY") == 0);
    FS_CHECK(strcmp(fs_slot_name(FS_SLOT_B), "B") == 0);
}

void fs_test_suite_boot(void)
{
    fs_test_suite("bootloader (A/B, fallback, recovery, anti-rollback, HAL)");
    FS_RUN_TEST(test_single_valid_slot_boots);
    FS_RUN_TEST(test_highest_version_wins);
    FS_RUN_TEST(test_tie_uses_preferred_slot);
    FS_RUN_TEST(test_rollback_rejected);
    FS_RUN_TEST(test_rollback_skipped_when_current_exists);
    FS_RUN_TEST(test_fallback_is_not_a_downgrade_path);
    FS_RUN_TEST(test_version_equal_to_minimum_boots_without_write);
    FS_RUN_TEST(test_fallback_when_preferred_tampered);
    FS_RUN_TEST(test_fallback_when_header_corrupt);
    FS_RUN_TEST(test_wrong_key_rejected_and_counter_untouched);
    FS_RUN_TEST(test_recovery_when_both_bad);
    FS_RUN_TEST(test_min_version_raised_only_after_success);
    FS_RUN_TEST(test_verify_slot_has_no_side_effects);
    FS_RUN_TEST(test_min_read_failure_fails_closed);
    FS_RUN_TEST(test_min_write_failure_still_boots);
    FS_RUN_TEST(test_flash_read_failure_rejects);
    FS_RUN_TEST(test_payload_streamed_in_chunks);
    FS_RUN_TEST(test_slot_size_limits);
    FS_RUN_TEST(test_invalid_configuration);
    FS_RUN_TEST(test_action_names);
}
