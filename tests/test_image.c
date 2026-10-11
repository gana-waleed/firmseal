/*
 * test_image.c - image format: layout, signing, strict parsing.
 */
#include <string.h>

#include "harness.h"
#include "image.h"

#define TEST_MAX_PAYLOAD 4032u /* as if the slot were 4096 bytes */

static uint8_t g_key[FS_IMAGE_KEY_SIZE];
static uint8_t g_other_key[FS_IMAGE_KEY_SIZE];
static uint8_t g_payload[TEST_MAX_PAYLOAD];
static uint8_t g_img[FS_IMAGE_HEADER_SIZE + TEST_MAX_PAYLOAD + 16u];

static void setup_keys(void)
{
    fs_test_fill(g_key, sizeof g_key, 0xC0FFEE);
    fs_test_fill(g_other_key, sizeof g_other_key, 0xBADC0DE);
}

/* Sign a deterministic payload into g_img; returns the image length. */
static size_t make_image(uint32_t version, uint32_t payload_len)
{
    size_t len = 0;

    setup_keys();
    fs_test_fill(g_payload, payload_len, version + 1u);
    FS_CHECK_STATUS(fs_image_sign(g_key, version, g_payload, payload_len,
                                  g_img, sizeof g_img, &len), FS_OK);
    return len;
}

/* Re-sign the header in g_img after a test edits a field, so that the
 * ONLY thing wrong with the image is the edited field. */
static void resign(size_t image_len)
{
    fs_image_compute_tag(g_key, g_img, &g_img[FS_IMAGE_HEADER_SIZE],
                         (uint32_t)(image_len - FS_IMAGE_HEADER_SIZE),
                         &g_img[FS_IMAGE_OFF_TAG]);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static fs_status_t verify(size_t len)
{
    return fs_image_verify_buffer(g_key, g_img, len, TEST_MAX_PAYLOAD, NULL);
}

/* The serialised header must be byte-exact little-endian, independent of
 * the host CPU and of C struct layout. */
static void test_header_layout_little_endian(void)
{
    static const uint8_t expected_fields[32] = {
        'F', 'S', 'E', 'L',
        0x01, 0x00, 0x00, 0x00, /* header_version 1 */
        0x04, 0x03, 0x02, 0x01, /* fw_version 0x01020304 */
        0x0d, 0x0c, 0x0b, 0x0a, /* payload_size 0x0a0b0c0d */
        0x00, 0x00, 0x00, 0x00, /* flags */
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 /* reserved */
    };
    fs_image_header_t hdr;
    fs_image_header_t parsed;
    uint8_t raw[FS_IMAGE_HEADER_SIZE];
    unsigned i;

    hdr.header_version = 1;
    hdr.fw_version = 0x01020304u;
    hdr.payload_size = 0x0a0b0c0du;
    hdr.flags = 0;
    for (i = 0; i < FS_IMAGE_TAG_SIZE; i++) {
        hdr.tag[i] = (uint8_t)(0xe0u + i);
    }
    fs_image_encode_header(&hdr, raw);
    FS_CHECK_MEM(raw, expected_fields, sizeof expected_fields);
    FS_CHECK_MEM(&raw[FS_IMAGE_OFF_TAG], hdr.tag, FS_IMAGE_TAG_SIZE);

    /* Round trip through the strict parser. */
    FS_CHECK_STATUS(fs_image_parse_header(raw, 0xffffffffu, &parsed), FS_OK);
    FS_CHECK(parsed.header_version == 1u);
    FS_CHECK(parsed.fw_version == 0x01020304u);
    FS_CHECK(parsed.payload_size == 0x0a0b0c0du);
    FS_CHECK(parsed.flags == 0u);
    FS_CHECK_MEM(parsed.tag, hdr.tag, FS_IMAGE_TAG_SIZE);
}

static void test_sign_verify_roundtrip(void)
{
    fs_image_header_t hdr;
    size_t len = make_image(5, 1000);

    FS_CHECK(len == FS_IMAGE_HEADER_SIZE + 1000u);
    FS_CHECK_STATUS(fs_image_verify_buffer(g_key, g_img, len,
                                           TEST_MAX_PAYLOAD, &hdr), FS_OK);
    FS_CHECK(hdr.fw_version == 5u);
    FS_CHECK(hdr.payload_size == 1000u);
    FS_CHECK(hdr.flags == 0u);
    FS_CHECK_MEM(&g_img[FS_IMAGE_HEADER_SIZE], g_payload, 1000);
}

static void test_empty_payload(void)
{
    size_t len = make_image(1, 0);

    FS_CHECK(len == FS_IMAGE_HEADER_SIZE);
    FS_CHECK_STATUS(verify(len), FS_OK);
}

static void test_wrong_key_rejected(void)
{
    size_t len = make_image(5, 777);

    FS_CHECK_STATUS(fs_image_verify_buffer(g_other_key, g_img, len,
                                           TEST_MAX_PAYLOAD, NULL),
                    FS_ERR_AUTH_FAILED);
}

static void test_truncated_rejected(void)
{
    size_t len = make_image(5, 500);

    FS_CHECK_STATUS(verify(0), FS_ERR_TRUNCATED);
    FS_CHECK_STATUS(verify(1), FS_ERR_TRUNCATED);
    FS_CHECK_STATUS(verify(FS_IMAGE_HEADER_SIZE - 1u), FS_ERR_TRUNCATED);
    FS_CHECK_STATUS(verify(FS_IMAGE_HEADER_SIZE), FS_ERR_TRUNCATED);
    FS_CHECK_STATUS(verify(len - 1u), FS_ERR_TRUNCATED);
    FS_CHECK_STATUS(verify(len), FS_OK);
}

static void test_trailing_data_rejected(void)
{
    size_t len = make_image(5, 500);

    g_img[len] = 0x00;
    FS_CHECK_STATUS(verify(len + 1u), FS_ERR_TRAILING_DATA);
}

/* payload_size values that are too large, including ones chosen so that
 * a careless "header_size + payload_size" check would wrap around. */
static void test_oversized_size_field_rejected(void)
{
    static const uint32_t bad_sizes[] = {
        TEST_MAX_PAYLOAD + 1u,
        0x7fffffffu,
        0xffffffc0u, /* 0x40 + 0xffffffc0 wraps to 0 in 32 bits */
        0xffffffc1u, /* ... wraps to 1 */
        0xffffffffu
    };
    fs_image_header_t hdr;
    size_t len = make_image(5, 100);
    size_t i;

    for (i = 0; i < sizeof bad_sizes / sizeof bad_sizes[0]; i++) {
        put_le32(&g_img[FS_IMAGE_OFF_PAYLOAD_SIZE], bad_sizes[i]);
        resign(len);
        FS_CHECK_STATUS(fs_image_parse_header(g_img, TEST_MAX_PAYLOAD, &hdr),
                        FS_ERR_SIZE_TOO_LARGE);
        FS_CHECK_STATUS(verify(len), FS_ERR_SIZE_TOO_LARGE);
    }

    /* Exactly the maximum is allowed by the parser. */
    put_le32(&g_img[FS_IMAGE_OFF_PAYLOAD_SIZE], TEST_MAX_PAYLOAD);
    FS_CHECK_STATUS(fs_image_parse_header(g_img, TEST_MAX_PAYLOAD, &hdr),
                    FS_OK);
    FS_CHECK(hdr.payload_size == TEST_MAX_PAYLOAD);
}

static void test_bad_magic_rejected(void)
{
    size_t len = make_image(5, 100);
    unsigned i;

    for (i = 0; i < FS_IMAGE_MAGIC_SIZE; i++) {
        g_img[i] ^= 0x20; /* e.g. 'F' -> 'f' */
        resign(len);
        FS_CHECK_STATUS(verify(len), FS_ERR_BAD_MAGIC);
        g_img[i] ^= 0x20;
    }
    /* Erased flash. */
    memset(g_img, 0xff, FS_IMAGE_HEADER_SIZE);
    FS_CHECK_STATUS(verify(len), FS_ERR_BAD_MAGIC);
}

static void test_bad_header_version_rejected(void)
{
    static const uint32_t bad_versions[] = { 0u, 2u, 0x100u, 0xffffffffu };
    size_t len = make_image(5, 100);
    size_t i;

    for (i = 0; i < sizeof bad_versions / sizeof bad_versions[0]; i++) {
        put_le32(&g_img[FS_IMAGE_OFF_HEADER_VERSION], bad_versions[i]);
        resign(len);
        FS_CHECK_STATUS(verify(len), FS_ERR_BAD_HEADER_VERSION);
    }
}

static void test_reserved_bytes_must_be_zero(void)
{
    size_t len = make_image(5, 100);
    unsigned i;

    for (i = 0; i < FS_IMAGE_RESERVED_SIZE; i++) {
        g_img[FS_IMAGE_OFF_RESERVED + i] = 0x01;
        resign(len);
        FS_CHECK_STATUS(verify(len), FS_ERR_BAD_RESERVED);
        g_img[FS_IMAGE_OFF_RESERVED + i] = 0x00;
    }
}

/* Every unknown flag bit is refused even in a correctly signed image. */
static void test_unknown_flags_rejected(void)
{
    size_t len = make_image(5, 100);
    unsigned bit;

    for (bit = 0; bit < 32u; bit++) {
        put_le32(&g_img[FS_IMAGE_OFF_FLAGS], (uint32_t)1u << bit);
        resign(len);
        FS_CHECK_STATUS(verify(len), FS_ERR_UNKNOWN_FLAGS);
    }
}

static void test_sign_argument_checks(void)
{
    uint8_t small[FS_IMAGE_HEADER_SIZE + 10u];
    size_t len = 0;

    setup_keys();
    fs_test_fill(g_payload, 100, 3);
    FS_CHECK_STATUS(fs_image_sign(g_key, 1, g_payload, 100, small,
                                  sizeof small, &len),
                    FS_ERR_BUFFER_TOO_SMALL);
    FS_CHECK_STATUS(fs_image_sign(g_key, 1, g_payload, 0, small, 10, &len),
                    FS_ERR_BUFFER_TOO_SMALL);
    FS_CHECK_STATUS(fs_image_sign(NULL, 1, g_payload, 10, g_img,
                                  sizeof g_img, &len), FS_ERR_INVALID_ARG);
    FS_CHECK_STATUS(fs_image_sign(g_key, 1, NULL, 10, g_img,
                                  sizeof g_img, &len), FS_ERR_INVALID_ARG);
    /* Total size would not fit in 32 bits: rejected before any copying. */
    FS_CHECK_STATUS(fs_image_sign(g_key, 1, g_payload, 0xffffffffu - 63u,
                                  g_img, sizeof g_img, &len),
                    FS_ERR_SIZE_TOO_LARGE);
    FS_CHECK_STATUS(fs_image_verify_buffer(NULL, g_img, 100,
                                           TEST_MAX_PAYLOAD, NULL),
                    FS_ERR_INVALID_ARG);
}

/* Status names exist for every code (used in logs and test output). */
static void test_status_names(void)
{
    FS_CHECK(strcmp(fs_status_name(FS_OK), "FS_OK") == 0);
    FS_CHECK(strcmp(fs_status_name(FS_ERR_AUTH_FAILED),
                    "FS_ERR_AUTH_FAILED") == 0);
    FS_CHECK(strcmp(fs_status_name(FS_ERR_ROLLBACK), "FS_ERR_ROLLBACK") == 0);
    FS_CHECK(strcmp(fs_status_name((fs_status_t)999), "FS_ERR_UNKNOWN") == 0);
    FS_CHECK(strlen(fs_status_describe(FS_ERR_BAD_MAGIC)) > 0u);
}

void fs_test_suite_image(void)
{
    fs_test_suite("image format (layout, sign/verify, strict parsing)");
    FS_RUN_TEST(test_header_layout_little_endian);
    FS_RUN_TEST(test_sign_verify_roundtrip);
    FS_RUN_TEST(test_empty_payload);
    FS_RUN_TEST(test_wrong_key_rejected);
    FS_RUN_TEST(test_truncated_rejected);
    FS_RUN_TEST(test_trailing_data_rejected);
    FS_RUN_TEST(test_oversized_size_field_rejected);
    FS_RUN_TEST(test_bad_magic_rejected);
    FS_RUN_TEST(test_bad_header_version_rejected);
    FS_RUN_TEST(test_reserved_bytes_must_be_zero);
    FS_RUN_TEST(test_unknown_flags_rejected);
    FS_RUN_TEST(test_sign_argument_checks);
    FS_RUN_TEST(test_status_names);
}
