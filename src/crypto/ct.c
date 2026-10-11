/*
 * ct.c - constant-time comparison and secure wiping.
 */
#include "ct.h"

int fs_ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    size_t i;

    /* OR together the XOR of every byte pair: diff stays 0 only if every
     * pair matched. We deliberately never "return early" at the first
     * mismatch. memcmp() does stop early, so its running time tells an
     * attacker how many leading bytes of a forged tag were right, and the
     * tag can then be guessed one byte at a time (about 256 * 32 tries
     * instead of 2^256). */
    for (i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }

    /* Turn diff into 1 (equal) or 0 (different) without a branch:
     * diff - 1 wraps around to 0xFFFFFFFF only when diff == 0, so bit 8
     * of the result is set only in that case. */
    return (int)((((uint32_t)diff - 1u) >> 8) & 1u);
}

void fs_secure_zero(void *buf, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)buf;

    while (len > 0) {
        *p = 0;
        p++;
        len--;
    }
}
