/*
 * test_crypto.c - SHA-256, HMAC-SHA256 and constant-time compare.
 *
 * Vector sources:
 *  - SHA-256 "abc" and the 448-bit "abcdbcde..." message: NIST example
 *    values for FIPS 180-4 (CSRC "Examples with Intermediate Values").
 *  - One million 'a': FIPS 180-2 Appendix B.3.
 *  - Empty string and the 896-bit message: widely published extra vectors.
 *  - HMAC: RFC 4231 test cases 1-7 (case 5 compares the first 128 bits,
 *    as the RFC specifies).
 * All expected values were also cross-checked against Python's hashlib /
 * hmac while writing these tests.
 */
#include <string.h>

#include "crypto/ct.h"
#include "crypto/hmac_sha256.h"
#include "crypto/sha256.h"
#include "harness.h"

/* ---- SHA-256 ---------------------------------------------------------- */

static void check_sha256(const char *msg, const char *expected_hex)
{
    uint8_t want[FS_SHA256_DIGEST_SIZE];
    uint8_t got[FS_SHA256_DIGEST_SIZE];

    fs_test_hex(expected_hex, want, sizeof want);
    fs_sha256((const uint8_t *)msg, strlen(msg), got);
    FS_CHECK_MEM(got, want, sizeof want);
}

static void test_sha256_nist_vectors(void)
{
    check_sha256("",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check_sha256("abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    /* 56 bytes: the padding no longer fits, forcing an extra block. */
    check_sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    check_sha256("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
                 "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");
}

static void test_sha256_million_a(void)
{
    static const char *expected =
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
    uint8_t chunk[1000];
    uint8_t want[FS_SHA256_DIGEST_SIZE];
    uint8_t got[FS_SHA256_DIGEST_SIZE];
    fs_sha256_ctx_t ctx;
    int i;

    /* 1,000,000 bytes fed as 1000 updates of 1000 bytes: exactly how the
     * bootloader streams flash, at a larger scale. */
    memset(chunk, 'a', sizeof chunk);
    fs_sha256_init(&ctx);
    for (i = 0; i < 1000; i++) {
        fs_sha256_update(&ctx, chunk, sizeof chunk);
    }
    fs_sha256_final(&ctx, got);
    fs_test_hex(expected, want, sizeof want);
    FS_CHECK_MEM(got, want, sizeof want);
}

/* For every length 0..300 (covering the padding edge cases at 55, 56, 63,
 * 64 and 119/120 bytes), hashing in pieces must equal hashing at once. */
static void test_sha256_streaming_equivalence(void)
{
    uint8_t msg[300];
    size_t len;

    fs_test_fill(msg, sizeof msg, 0x5eed);
    for (len = 0; len <= sizeof msg; len++) {
        uint8_t ref[FS_SHA256_DIGEST_SIZE];
        uint8_t got[FS_SHA256_DIGEST_SIZE];
        fs_sha256_ctx_t ctx;
        size_t i;

        fs_sha256(msg, len, ref);

        /* One byte at a time. */
        fs_sha256_init(&ctx);
        for (i = 0; i < len; i++) {
            fs_sha256_update(&ctx, &msg[i], 1);
        }
        fs_sha256_final(&ctx, got);
        FS_CHECK_MEM(got, ref, sizeof ref);

        /* Two uneven pieces, plus an empty update in the middle. */
        fs_sha256_init(&ctx);
        fs_sha256_update(&ctx, msg, len / 3u);
        fs_sha256_update(&ctx, msg, 0);
        fs_sha256_update(&ctx, &msg[len / 3u], len - len / 3u);
        fs_sha256_final(&ctx, got);
        FS_CHECK_MEM(got, ref, sizeof ref);
    }
}

/* ---- HMAC-SHA256 ------------------------------------------------------ */

static void check_hmac(const uint8_t *key, size_t key_len,
                       const uint8_t *data, size_t data_len,
                       const char *expected_hex)
{
    uint8_t want[FS_HMAC_SHA256_SIZE];
    uint8_t got[FS_HMAC_SHA256_SIZE];
    size_t want_len = fs_test_hex(expected_hex, want, sizeof want);

    fs_hmac_sha256(key, key_len, data, data_len, got);
    FS_CHECK_MEM(got, want, want_len);
}

static void test_hmac_rfc4231(void)
{
    uint8_t key[131];
    uint8_t data[50];
    size_t i;

    /* Test case 1: 20-byte key of 0x0b, "Hi There". */
    memset(key, 0x0b, 20);
    check_hmac(key, 20, (const uint8_t *)"Hi There", 8,
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

    /* Test case 2: short key "Jefe". */
    check_hmac((const uint8_t *)"Jefe", 4,
               (const uint8_t *)"what do ya want for nothing?", 28,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    /* Test case 3: 20 x 0xaa key, 50 x 0xdd data. */
    memset(key, 0xaa, 20);
    memset(data, 0xdd, 50);
    check_hmac(key, 20, data, 50,
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");

    /* Test case 4: key 0x01..0x19, 50 x 0xcd data. */
    for (i = 0; i < 25; i++) {
        key[i] = (uint8_t)(i + 1);
    }
    memset(data, 0xcd, 50);
    check_hmac(key, 25, data, 50,
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");

    /* Test case 5: output truncated to 128 bits. */
    memset(key, 0x0c, 20);
    check_hmac(key, 20, (const uint8_t *)"Test With Truncation", 20,
               "a3b6167473100ee06e0c796c2955552b");

    /* Test cases 6 and 7: 131-byte key, longer than the 64-byte block,
     * so it must be hashed first. */
    memset(key, 0xaa, 131);
    check_hmac(key, 131, (const uint8_t *)
               "Test Using Larger Than Block-Size Key - Hash Key First", 54,
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    check_hmac(key, 131, (const uint8_t *)
               "This is a test using a larger than block-size key and a "
               "larger than block-size data. The key needs to be hashed "
               "before being used by the HMAC algorithm.", 152,
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
}

static void test_hmac_streaming_equivalence(void)
{
    uint8_t key[32];
    uint8_t msg[200];
    size_t len;

    fs_test_fill(key, sizeof key, 7);
    fs_test_fill(msg, sizeof msg, 8);
    for (len = 0; len <= sizeof msg; len += 7) {
        uint8_t ref[FS_HMAC_SHA256_SIZE];
        uint8_t got[FS_HMAC_SHA256_SIZE];
        fs_hmac_sha256_ctx_t ctx;
        size_t i;

        fs_hmac_sha256(key, sizeof key, msg, len, ref);
        fs_hmac_sha256_init(&ctx, key, sizeof key);
        for (i = 0; i < len; i++) {
            fs_hmac_sha256_update(&ctx, &msg[i], 1);
        }
        fs_hmac_sha256_final(&ctx, got);
        FS_CHECK_MEM(got, ref, sizeof ref);
    }
}

/* Changing one key bit must change the tag (sanity check on key use). */
static void test_hmac_key_sensitivity(void)
{
    uint8_t key[32];
    uint8_t tag1[FS_HMAC_SHA256_SIZE];
    uint8_t tag2[FS_HMAC_SHA256_SIZE];
    const uint8_t *msg = (const uint8_t *)"firmware";

    fs_test_fill(key, sizeof key, 99);
    fs_hmac_sha256(key, sizeof key, msg, 8, tag1);
    key[31] ^= 0x01;
    fs_hmac_sha256(key, sizeof key, msg, 8, tag2);
    FS_CHECK(memcmp(tag1, tag2, sizeof tag1) != 0);
}

/* ---- Constant-time helpers ------------------------------------------- */

static void test_ct_equal(void)
{
    uint8_t a[32];
    uint8_t b[32];
    size_t i;

    fs_test_fill(a, sizeof a, 1234);
    memcpy(b, a, sizeof b);
    FS_CHECK(fs_ct_equal(a, b, sizeof a) == 1);
    FS_CHECK(fs_ct_equal(a, b, 0) == 1);

    /* A difference in any position, low bit or high bit, is detected. */
    for (i = 0; i < sizeof a; i++) {
        b[i] ^= 0x01;
        FS_CHECK(fs_ct_equal(a, b, sizeof a) == 0);
        b[i] ^= 0x81;
        FS_CHECK(fs_ct_equal(a, b, sizeof a) == 0);
        b[i] ^= 0x80;
    }
    FS_CHECK(fs_ct_equal(a, b, sizeof a) == 1);
}

static void test_secure_zero(void)
{
    uint8_t buf[40];
    size_t i;
    int all_zero = 1;

    memset(buf, 0xa5, sizeof buf);
    fs_secure_zero(buf, sizeof buf);
    for (i = 0; i < sizeof buf; i++) {
        if (buf[i] != 0) {
            all_zero = 0;
        }
    }
    FS_CHECK(all_zero);
}

void fs_test_suite_crypto(void)
{
    fs_test_suite("crypto (SHA-256, HMAC-SHA256, constant-time)");
    FS_RUN_TEST(test_sha256_nist_vectors);
    FS_RUN_TEST(test_sha256_million_a);
    FS_RUN_TEST(test_sha256_streaming_equivalence);
    FS_RUN_TEST(test_hmac_rfc4231);
    FS_RUN_TEST(test_hmac_streaming_equivalence);
    FS_RUN_TEST(test_hmac_key_sensitivity);
    FS_RUN_TEST(test_ct_equal);
    FS_RUN_TEST(test_secure_zero);
}
