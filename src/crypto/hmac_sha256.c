/*
 * hmac_sha256.c - HMAC-SHA256 following RFC 2104.
 *
 * Why not just SHA-256(key || message)? Because SHA-256 is a
 * Merkle-Damgard hash: from H(key || m) alone an attacker can compute
 * H(key || m || padding || extra) without knowing the key ("length
 * extension"). HMAC's nested construction - an inner hash wrapped in an
 * outer keyed hash - closes that hole and has a security proof.
 */
#include "hmac_sha256.h"
#include "ct.h" /* fs_secure_zero */

#define FS_HMAC_IPAD 0x36u
#define FS_HMAC_OPAD 0x5cu

void fs_hmac_sha256_init(fs_hmac_sha256_ctx_t *ctx,
                         const uint8_t *key, size_t key_len)
{
    uint8_t k0[FS_SHA256_BLOCK_SIZE];  /* key normalised to one block */
    uint8_t pad[FS_SHA256_BLOCK_SIZE]; /* K0 ^ ipad, then K0 ^ opad */
    size_t i;

    /* Step 1: build K0. Start from all zeros (this is the zero padding). */
    for (i = 0; i < FS_SHA256_BLOCK_SIZE; i++) {
        k0[i] = 0;
    }
    if (key_len > FS_SHA256_BLOCK_SIZE) {
        /* Keys longer than a block are replaced by their hash. */
        fs_sha256(key, key_len, k0);
    } else {
        for (i = 0; i < key_len; i++) {
            k0[i] = key[i];
        }
    }

    /* Step 2: the inner hash starts with K0 ^ ipad. */
    for (i = 0; i < FS_SHA256_BLOCK_SIZE; i++) {
        pad[i] = (uint8_t)(k0[i] ^ FS_HMAC_IPAD);
    }
    fs_sha256_init(&ctx->inner);
    fs_sha256_update(&ctx->inner, pad, sizeof pad);

    /* Step 3: the outer hash starts with K0 ^ opad. We absorb that block
     * now, so the raw key does not have to be kept around until final(). */
    for (i = 0; i < FS_SHA256_BLOCK_SIZE; i++) {
        pad[i] = (uint8_t)(k0[i] ^ FS_HMAC_OPAD);
    }
    fs_sha256_init(&ctx->outer);
    fs_sha256_update(&ctx->outer, pad, sizeof pad);

    /* The key material on our stack is no longer needed: erase it. */
    fs_secure_zero(k0, sizeof k0);
    fs_secure_zero(pad, sizeof pad);
}

void fs_hmac_sha256_update(fs_hmac_sha256_ctx_t *ctx,
                           const uint8_t *data, size_t len)
{
    /* The message only ever goes into the inner hash. */
    fs_sha256_update(&ctx->inner, data, len);
}

void fs_hmac_sha256_final(fs_hmac_sha256_ctx_t *ctx,
                          uint8_t mac[FS_HMAC_SHA256_SIZE])
{
    uint8_t inner_hash[FS_SHA256_DIGEST_SIZE];

    /* Finish the inner hash, then feed its 32-byte result to the outer
     * hash: tag = H((K0 ^ opad) || H((K0 ^ ipad) || m)). */
    fs_sha256_final(&ctx->inner, inner_hash);
    fs_sha256_update(&ctx->outer, inner_hash, sizeof inner_hash);
    fs_sha256_final(&ctx->outer, mac);

    fs_secure_zero(inner_hash, sizeof inner_hash);
    fs_secure_zero(ctx, sizeof *ctx);
}

void fs_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t len,
                    uint8_t mac[FS_HMAC_SHA256_SIZE])
{
    fs_hmac_sha256_ctx_t ctx;

    fs_hmac_sha256_init(&ctx, key, key_len);
    fs_hmac_sha256_update(&ctx, data, len);
    fs_hmac_sha256_final(&ctx, mac);
}
