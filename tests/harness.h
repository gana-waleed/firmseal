/*
 * harness.h - a deliberately tiny unit-test harness (no dependencies).
 *
 * FS_CHECK(...) records one check and prints the file/line of any failure.
 * FS_RUN_TEST(fn) runs one test function and prints PASS/FAIL with the
 * number of checks it made. fs_test_summary() prints the totals and
 * returns the process exit code (0 only if nothing failed).
 */
#ifndef FS_TEST_HARNESS_H
#define FS_TEST_HARNESS_H

#include <stddef.h>
#include <stdint.h>

#include "status.h"

void fs_test_check(int ok, const char *expr, const char *file, int line);
void fs_test_check_status(fs_status_t got, fs_status_t want,
                          const char *expr, const char *file, int line);
void fs_test_check_mem(const uint8_t *got, const uint8_t *want, size_t len,
                       const char *expr, const char *file, int line);

#define FS_CHECK(cond) \
    fs_test_check((cond) != 0, #cond, __FILE__, __LINE__)
#define FS_CHECK_STATUS(expr, want) \
    fs_test_check_status((expr), (want), #expr, __FILE__, __LINE__)
#define FS_CHECK_MEM(got, want, len) \
    fs_test_check_mem((got), (want), (len), #got, __FILE__, __LINE__)

void fs_test_suite(const char *name);
void fs_test_run(const char *name, void (*fn)(void));
#define FS_RUN_TEST(fn) fs_test_run(#fn, fn)

int fs_test_summary(void);

/* Decode a hex string into out; returns the number of bytes. Aborts the
 * test program on malformed input (a bug in the test itself). */
size_t fs_test_hex(const char *hex, uint8_t *out, size_t out_cap);

/* Fill buf with deterministic pseudo-random bytes. */
void fs_test_fill(uint8_t *buf, size_t len, uint32_t seed);

/* Test suites, one per file. */
void fs_test_suite_crypto(void);
void fs_test_suite_image(void);
void fs_test_suite_boot(void);
void fs_test_suite_tamper(void);

#endif /* FS_TEST_HARNESS_H */
