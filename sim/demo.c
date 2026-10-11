/*
 * demo.c - scripted secure-boot scenarios on the flash simulator.
 *
 * Each scenario prepares the two flash slots and the anti-rollback
 * counter, runs the real bootloader library (fs_boot_select) against the
 * simulated HAL, prints the bootloader's own log, and compares the outcome
 * with what a correct secure bootloader must do.
 *
 * Exit status: 0 if every scenario behaved as expected, 1 otherwise.
 */
#include <stdio.h>
#include <string.h>

#include "boot.h"
#include "flash_sim.h"
#include "image.h"

/* DEMO ONLY. Fixed, public keys so the output is reproducible. A real
 * device key must be random and secret (see `firmseal keygen`). */
static const uint8_t demo_device_key[FS_IMAGE_KEY_SIZE] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};

/* The attacker's own key: images signed with it must never boot. */
static const uint8_t demo_attacker_key[FS_IMAGE_KEY_SIZE] = {
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7,
    0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf
};

static fs_sim_t g_sim; /* 32 KiB of "flash": static, not on the stack */
static uint8_t  g_payload[FS_SIM_SLOT_SIZE];
static uint8_t  g_image[FS_SIM_SLOT_SIZE];

/* ---- Building fake firmware ------------------------------------------ */

/* Payload size grows with the version so each image is distinguishable. */
static uint32_t demo_payload_size(uint32_t version)
{
    return 4000u + 300u * version;
}

/* Fake firmware: a text banner followed by deterministic pseudo-random
 * bytes (xorshift32), standing in for machine code. */
static uint32_t demo_make_payload(uint32_t version, uint8_t *out)
{
    uint32_t len = demo_payload_size(version);
    uint32_t state = 0x9e3779b9u ^ version;
    uint32_t i;
    int banner = sprintf((char *)out, "FIRMSEAL DEMO APP v%lu",
                         (unsigned long)version);

    for (i = (uint32_t)banner; i < len; i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out[i] = (uint8_t)state;
    }
    return len;
}

/* Sign a fake firmware of the given version and program it into a slot. */
static uint32_t demo_load(fs_slot_t slot, const uint8_t *key,
                          uint32_t version, const char *how)
{
    uint32_t payload_len = demo_make_payload(version, g_payload);
    size_t image_len = 0;

    if (fs_image_sign(key, version, g_payload, payload_len, g_image,
                      sizeof g_image, &image_len) != FS_OK ||
        fs_sim_load_slot(&g_sim, slot, g_image, (uint32_t)image_len) != 0) {
        printf("    internal error: could not build demo image\n");
        return 0;
    }
    printf("    setup : slot %s <- v%lu, %lu-byte payload, %s\n",
           fs_slot_name(slot), (unsigned long)version,
           (unsigned long)payload_len, how);
    return (uint32_t)image_len;
}

/* ---- Running and checking one scenario ------------------------------- */

static void demo_header(int number, const char *title, const char *why)
{
    printf("\n[%d] %s\n", number, title);
    printf("    why   : %s\n", why);
}

static void demo_start(uint32_t min_version)
{
    fs_sim_init(&g_sim, min_version);
    g_sim.verbose = 1;
    g_sim.log_prefix = "    | ";
}

/* Run the bootloader and compare with the expected action and final
 * anti-rollback minimum. Returns 1 if the outcome matched. */
static int demo_boot(fs_boot_action_t want_action, uint32_t want_min)
{
    fs_hal_t hal;
    fs_boot_config_t cfg;
    fs_boot_decision_t d;
    int ok;

    printf("    setup : anti-rollback minimum = %lu\n",
           (unsigned long)g_sim.otp_min_version);

    fs_sim_make_hal(&g_sim, &hal);
    fs_sim_make_config(&cfg, demo_device_key);
    fs_boot_select(&hal, &cfg, &d);

    ok = (d.action == want_action) && (g_sim.otp_min_version == want_min);

    if (d.action == FS_BOOT_RECOVERY) {
        printf("    result: RECOVERY, minimum %lu -> %lu\n",
               (unsigned long)d.min_version_before,
               (unsigned long)g_sim.otp_min_version);
    } else {
        printf("    result: %s (v%lu), minimum %lu -> %lu  "
               "[%u flash reads, largest %lu bytes]\n",
               fs_boot_action_name(d.action), (unsigned long)d.fw_version,
               (unsigned long)d.min_version_before,
               (unsigned long)g_sim.otp_min_version, g_sim.flash_reads,
               (unsigned long)g_sim.largest_read);
    }
    printf("    expect: %s, minimum %lu  ->  %s\n",
           fs_boot_action_name(want_action), (unsigned long)want_min,
           ok ? "AS EXPECTED" : "UNEXPECTED!");
    return ok;
}

/* ---- The five scenarios ---------------------------------------------- */

static int scenario_valid_boot(void)
{
    demo_header(1, "Valid image boots",
                "normal case: both slots genuine, the newest one must run");
    demo_start(1);
    demo_load(FS_SLOT_A, demo_device_key, 2, "signed with device key");
    demo_load(FS_SLOT_B, demo_device_key, 1, "signed with device key");
    return demo_boot(FS_BOOT_SLOT_A, 2);
}

static int scenario_tampered(void)
{
    /* Payload byte 1234 sits at slot offset 64 + 1234. */
    const uint32_t where = FS_IMAGE_HEADER_SIZE + 1234u;
    uint8_t *slot_a;
    uint8_t before;

    demo_header(2, "One byte of slot A tampered",
                "a modified update (malware patch, bit rot) must not run");
    demo_start(1);
    demo_load(FS_SLOT_A, demo_device_key, 2, "signed with device key");
    demo_load(FS_SLOT_B, demo_device_key, 1, "signed with device key");

    slot_a = fs_sim_slot_ptr(&g_sim, FS_SLOT_A);
    before = slot_a[where];
    slot_a[where] = (uint8_t)(before ^ 0x5au);
    printf("    attack: slot A byte at offset 0x%04lx changed 0x%02x -> "
           "0x%02x\n", (unsigned long)where, before, slot_a[where]);
    return demo_boot(FS_BOOT_SLOT_B, 1);
}

static int scenario_rollback(void)
{
    uint8_t *slot_b;

    demo_header(3, "Rollback: old but correctly signed image",
                "v2 has a known vulnerability; the device already ran v3");
    demo_start(3);
    demo_load(FS_SLOT_A, demo_device_key, 2,
              "signed with device key (old, vulnerable)");
    demo_load(FS_SLOT_B, demo_device_key, 3, "signed with device key");

    /* The attacker also damages v3 hoping the bootloader "falls back" to
     * the old image. Without anti-rollback, v2 would now boot. */
    slot_b = fs_sim_slot_ptr(&g_sim, FS_SLOT_B);
    slot_b[FS_IMAGE_HEADER_SIZE] ^= 0x01u;
    printf("    attack: slot B (v3) corrupted to force a fall back to v2\n");
    return demo_boot(FS_BOOT_RECOVERY, 3);
}

static int scenario_wrong_key(void)
{
    demo_header(4, "Image signed with the wrong key",
                "attacker signs their own firmware and claims version 9");
    demo_start(3);
    demo_load(FS_SLOT_A, demo_attacker_key, 9, "signed with ATTACKER key");
    demo_load(FS_SLOT_B, demo_device_key, 3, "signed with device key");
    /* Expect: slot A rejected, slot B boots, and the minimum must NOT be
     * raised to the attacker's claimed version 9. */
    return demo_boot(FS_BOOT_SLOT_B, 3);
}

static int scenario_both_bad(void)
{
    uint32_t image_len;
    uint8_t *slot_a;

    demo_header(5, "Both slots bad",
                "power lost during an update, and no backup image present");
    demo_start(2);
    image_len = demo_load(FS_SLOT_A, demo_device_key, 4,
                          "signed with device key");

    /* Keep only the first 2000 bytes, as if power failed mid-write;
     * the rest of the slot stays erased (0xFF). */
    slot_a = fs_sim_slot_ptr(&g_sim, FS_SLOT_A);
    memset(&slot_a[2000], FS_SIM_ERASED, image_len - 2000u);
    printf("    fault : slot A write interrupted after 2000 of %lu bytes\n",
           (unsigned long)image_len);
    printf("    setup : slot B <- erased (0xFF)\n");
    return demo_boot(FS_BOOT_RECOVERY, 2);
}

int main(void)
{
    int passed = 0;
    const int total = 5;

    printf("FirmSeal secure-boot demo (host flash simulator)\n");
    printf("================================================\n");
    printf("flash  : slot A @ 0x%05lx, slot B @ 0x%05lx, %lu bytes each\n",
           (unsigned long)FS_SIM_SLOT_A_OFFSET,
           (unsigned long)FS_SIM_SLOT_B_OFFSET,
           (unsigned long)FS_SIM_SLOT_SIZE);
    printf("verify : HMAC-SHA256, streamed in %lu-byte chunks, "
           "constant-time tag compare\n", (unsigned long)FS_BOOT_CHUNK_SIZE);
    printf("key    : fixed DEMO key (public; for reproducible output only)\n");

    passed += scenario_valid_boot();
    passed += scenario_tampered();
    passed += scenario_rollback();
    passed += scenario_wrong_key();
    passed += scenario_both_bad();

    printf("\nSummary: %d/%d scenarios behaved as expected.\n", passed, total);
    return (passed == total) ? 0 : 1;
}
