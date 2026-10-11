/*
 * sha256.h - SHA-256 hash (FIPS 180-4), streaming interface.
 *
 * Why streaming (init / update / final) instead of one call over a buffer?
 * A firmware image can be hundreds of kilobytes while a microcontroller may
 * have only a few kilobytes of RAM. With a streaming API the bootloader can
 * read flash a small chunk at a time and feed each chunk to update(), so the
 * whole image never has to be in RAM at once.
 *
 * Device-side code: depends only on <stddef.h> and <stdint.h>, which C99
 * guarantees even on bare-metal ("freestanding") targets.
 */
#ifndef FS_SHA256_H
#define FS_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define FS_SHA256_BLOCK_SIZE  64u /* bytes per compression-function block */
#define FS_SHA256_DIGEST_SIZE 32u /* 256-bit output */

typedef struct {
    uint32_t state[8];                    /* H0..H7: the running hash value */
    uint64_t total_len;                   /* message bytes absorbed so far */
    uint8_t  block[FS_SHA256_BLOCK_SIZE]; /* partial block waiting for data */
    size_t   block_len;                   /* valid bytes in block[] (0..63) */
} fs_sha256_ctx_t;

/* Start a new hash computation. */
void fs_sha256_init(fs_sha256_ctx_t *ctx);

/* Absorb len bytes. May be called any number of times with any lengths;
 * the result only depends on the concatenation of all data. */
void fs_sha256_update(fs_sha256_ctx_t *ctx, const uint8_t *data, size_t len);

/* Apply padding, write the 32-byte digest and wipe the context. */
void fs_sha256_final(fs_sha256_ctx_t *ctx,
                     uint8_t digest[FS_SHA256_DIGEST_SIZE]);

/* One-shot convenience wrapper: init + update + final. */
void fs_sha256(const uint8_t *data, size_t len,
               uint8_t digest[FS_SHA256_DIGEST_SIZE]);

#endif /* FS_SHA256_H */
