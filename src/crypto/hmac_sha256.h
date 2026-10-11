/*
 * hmac_sha256.h - HMAC-SHA256 (RFC 2104 / FIPS 198-1), streaming interface.
 *
 *   HMAC(K, m) = H( (K0 ^ opad) || H( (K0 ^ ipad) || m ) )
 *
 * where K0 is the key padded with zeros to the 64-byte block size (keys
 * longer than 64 bytes are hashed first), ipad = 0x36 repeated and
 * opad = 0x5c repeated.
 *
 * Like SHA-256, it is streaming so a large firmware image can be
 * authenticated in small chunks.
 */
#ifndef FS_HMAC_SHA256_H
#define FS_HMAC_SHA256_H

#include <stddef.h>
#include <stdint.h>

#include "sha256.h"

#define FS_HMAC_SHA256_SIZE 32u /* tag length in bytes */

typedef struct {
    fs_sha256_ctx_t inner; /* H((K0 ^ ipad) || message...), in progress */
    fs_sha256_ctx_t outer; /* H((K0 ^ opad) || ...), opad block absorbed */
} fs_hmac_sha256_ctx_t;

/* Start a MAC computation with the given key (any length). */
void fs_hmac_sha256_init(fs_hmac_sha256_ctx_t *ctx,
                         const uint8_t *key, size_t key_len);

/* Absorb message bytes; may be called any number of times. */
void fs_hmac_sha256_update(fs_hmac_sha256_ctx_t *ctx,
                           const uint8_t *data, size_t len);

/* Write the 32-byte tag and wipe the context. */
void fs_hmac_sha256_final(fs_hmac_sha256_ctx_t *ctx,
                          uint8_t mac[FS_HMAC_SHA256_SIZE]);

/* One-shot convenience wrapper. */
void fs_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t len,
                    uint8_t mac[FS_HMAC_SHA256_SIZE]);

#endif /* FS_HMAC_SHA256_H */
