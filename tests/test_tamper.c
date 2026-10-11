/*
 * test_tamper.c - exhaustive single-bit tamper test.
 *
 * Take one small, correctly signed image and flip every single bit of it,
 * one at a time: header, tag and payload. Every one of those modified
 * images must be rejected, both by
 *   - the host-side whole-buffer verifier (fs_image_verify_buffer), and
 *   - the device-side streaming verifier (fs_boot_verify_slot) reading
 *     from simulated flash.
 * The test also records WHICH check caught each flip.
 */
#include <stdio.h>

#include "boot.h"
#include "flash_sim.h"
#include "harness.h"
#include "image.h"

/* 600 bytes = 2 full 256-byte chunks plus a partial one, so the streaming
 * loop's chunk boundaries are covered too. */
#define TAMPER_PAYLOAD_SIZE 600u
#define TAMPER_IMAGE_SIZE   (FS_IMAGE_HEADER_SIZE + TAMPER_PAYLOAD_SIZE)
#define STATUS_SLOTS        32 /* larger than the number of status codes */

static fs_sim_t g_sim;
static uint8_t  g_key[FS_IMAGE_KEY_SIZE];
static uint8_t  g_payload[TAMPER_PAYLOAD_SIZE];
static uint8_t  g_img[TAMPER_IMAGE_SIZE];

static void print_histogram(const char *label, const unsigned *hist)
{
    int s;

    printf("        %s:", label);
    for (s = 0; s < STATUS_SLOTS; s++) {
        if (hist[s] != 0u) {
            printf(" %s=%u", fs_status_name((fs_status_t)s), hist[s]);
        }
    }
    printf("\n");
}

static void test_exhaustive_single_bit_flips(void)
{
    const uint32_t max_payload = FS_SIM_SLOT_SIZE - FS_IMAGE_HEADER_SIZE;
    unsigned hist_buffer[STATUS_SLOTS] = { 0 };
    unsigned hist_boot[STATUS_SLOTS] = { 0 };
    unsigned flips = 0;
    unsigned accepted_buffer = 0;
    unsigned accepted_boot = 0;
    fs_hal_t hal;
    fs_boot_config_t cfg;
    uint8_t *slot;
    size_t len = 0;
    size_t byte;
    unsigned bit;

    fs_test_fill(g_key, sizeof g_key, 0x7a3e);
    fs_test_fill(g_payload, sizeof g_payload, 0x51ab);
    FS_CHECK_STATUS(fs_image_sign(g_key, 7, g_payload, TAMPER_PAYLOAD_SIZE,
                                  g_img, sizeof g_img, &len), FS_OK);
    FS_CHECK(len == TAMPER_IMAGE_SIZE);

    fs_sim_init(&g_sim, 0);
    fs_sim_make_hal(&g_sim, &hal);
    fs_sim_make_config(&cfg, g_key);
    FS_CHECK(fs_sim_load_slot(&g_sim, FS_SLOT_A, g_img, (uint32_t)len) == 0);
    slot = fs_sim_slot_ptr(&g_sim, FS_SLOT_A);

    /* Baseline: the untouched image is accepted by both verifiers. */
    FS_CHECK_STATUS(fs_image_verify_buffer(g_key, g_img, len, max_payload,
                                           NULL), FS_OK);
    FS_CHECK_STATUS(fs_boot_verify_slot(&hal, &cfg, FS_SLOT_A, 0, NULL),
                    FS_OK);

    for (byte = 0; byte < len; byte++) {
        for (bit = 0; bit < 8u; bit++) {
            const uint8_t mask = (uint8_t)(1u << bit);
            fs_status_t st_buffer;
            fs_status_t st_boot;

            g_img[byte] ^= mask;
            slot[byte] ^= mask;

            st_buffer = fs_image_verify_buffer(g_key, g_img, len,
                                               max_payload, NULL);
            st_boot = fs_boot_verify_slot(&hal, &cfg, FS_SLOT_A, 0, NULL);

            g_img[byte] ^= mask; /* undo */
            slot[byte] ^= mask;

            flips++;
            hist_buffer[(int)st_buffer % STATUS_SLOTS]++;
            hist_boot[(int)st_boot % STATUS_SLOTS]++;
            if (st_buffer == FS_OK) {
                accepted_buffer++;
                printf("      ACCEPTED by buffer verifier: byte %lu bit %u\n",
                       (unsigned long)byte, bit);
            }
            if (st_boot == FS_OK) {
                accepted_boot++;
                printf("      ACCEPTED by bootloader: byte %lu bit %u\n",
                       (unsigned long)byte, bit);
            }
        }
    }

    printf("        bit flips tested: %u (every bit of a %lu-byte image)\n",
           flips, (unsigned long)len);
    printf("        accepted: buffer verifier %u, bootloader %u\n",
           accepted_buffer, accepted_boot);
    print_histogram("caught by (buffer)", hist_buffer);
    print_histogram("caught by (boot)  ", hist_boot);

    FS_CHECK(flips == TAMPER_IMAGE_SIZE * 8u);
    FS_CHECK(accepted_buffer == 0u);
    FS_CHECK(accepted_boot == 0u);

    /* Every flip was undone: the original must still verify, proving the
     * rejections above were caused by the flips and not a broken setup. */
    FS_CHECK_STATUS(fs_image_verify_buffer(g_key, g_img, len, max_payload,
                                           NULL), FS_OK);
    FS_CHECK_STATUS(fs_boot_verify_slot(&hal, &cfg, FS_SLOT_A, 0, NULL),
                    FS_OK);
    FS_CHECK(g_sim.otp_writes == 0u);
}

void fs_test_suite_tamper(void)
{
    fs_test_suite("exhaustive tamper test");
    FS_RUN_TEST(test_exhaustive_single_bit_flips);
}
