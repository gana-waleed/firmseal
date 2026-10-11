/*
 * harness.c - implementation of the tiny test harness.
 */
#include "harness.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned fs_total_checks;
static unsigned fs_total_failures;
static unsigned fs_tests_run;
static unsigned fs_tests_failed;

void fs_test_check(int ok, const char *expr, const char *file, int line)
{
    fs_total_checks++;
    if (!ok) {
        fs_total_failures++;
        printf("      FAIL %s:%d: %s\n", file, line, expr);
    }
}

void fs_test_check_status(fs_status_t got, fs_status_t want,
                          const char *expr, const char *file, int line)
{
    fs_total_checks++;
    if (got != want) {
        fs_total_failures++;
        printf("      FAIL %s:%d: %s returned %s, expected %s\n", file, line,
               expr, fs_status_name(got), fs_status_name(want));
    }
}

void fs_test_check_mem(const uint8_t *got, const uint8_t *want, size_t len,
                       const char *expr, const char *file, int line)
{
    fs_total_checks++;
    if (memcmp(got, want, len) != 0) {
        size_t i;
        fs_total_failures++;
        printf("      FAIL %s:%d: %s differs\n        got : ", file, line,
               expr);
        for (i = 0; i < len; i++) {
            printf("%02x", got[i]);
        }
        printf("\n        want: ");
        for (i = 0; i < len; i++) {
            printf("%02x", want[i]);
        }
        printf("\n");
    }
}

void fs_test_suite(const char *name)
{
    printf("\n%s\n", name);
}

void fs_test_run(const char *name, void (*fn)(void))
{
    unsigned checks_before = fs_total_checks;
    unsigned failures_before = fs_total_failures;

    fn();
    fs_tests_run++;
    if (fs_total_failures != failures_before) {
        fs_tests_failed++;
        printf("  FAIL  %s\n", name);
    } else {
        printf("  PASS  %s (%u checks)\n", name,
               fs_total_checks - checks_before);
    }
}

int fs_test_summary(void)
{
    printf("\n%u tests, %u checks, %u failed checks, %u failed tests\n",
           fs_tests_run, fs_total_checks, fs_total_failures, fs_tests_failed);
    printf("%s\n", fs_total_failures == 0 ? "ALL TESTS PASSED"
                                          : "SOME TESTS FAILED");
    return fs_total_failures == 0 ? 0 : 1;
}

static int fs_test_hex_digit(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

size_t fs_test_hex(const char *hex, uint8_t *out, size_t out_cap)
{
    size_t len = strlen(hex);
    size_t i;

    if (len % 2u != 0u || len / 2u > out_cap) {
        printf("test bug: bad hex string length\n");
        exit(2);
    }
    for (i = 0; i < len / 2u; i++) {
        int hi = fs_test_hex_digit(hex[2u * i]);
        int lo = fs_test_hex_digit(hex[2u * i + 1u]);
        if (hi < 0 || lo < 0) {
            printf("test bug: bad hex digit\n");
            exit(2);
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return len / 2u;
}

void fs_test_fill(uint8_t *buf, size_t len, uint32_t seed)
{
    uint32_t state = seed ? seed : 1u; /* xorshift32 must not start at 0 */
    size_t i;

    for (i = 0; i < len; i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        buf[i] = (uint8_t)(state >> 24);
    }
}
