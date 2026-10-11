/*
 * sha256.c - SHA-256 written from the FIPS 180-4 specification.
 *
 * Section numbers in comments refer to FIPS 180-4 (August 2015).
 *
 * Portability notes:
 *  - Message words are assembled from bytes with shifts, so the code gives
 *    the same answer on little- and big-endian CPUs.
 *  - Bytes are cast to uint32_t BEFORE shifting. Otherwise a uint8_t is
 *    promoted to int, and "x << 24" overflows a signed int (undefined
 *    behaviour), or is simply wrong on 16-bit-int targets such as AVR.
 *  - All arithmetic is on uint32_t, where wrap-around modulo 2^32 is
 *    exactly what SHA-256 needs and is well defined in C.
 */
#include "sha256.h"
#include "ct.h" /* fs_secure_zero */

/* Round constants K0..K63 (section 4.2.2): the first 32 bits of the
 * fractional parts of the cube roots of the first 64 prime numbers. */
static const uint32_t fs_sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

/* Initial hash value H(0) (section 5.3.3): the first 32 bits of the
 * fractional parts of the square roots of the first 8 prime numbers. */
static const uint32_t fs_sha256_h0[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

/* ---- The six logical functions of section 4.1.2 ---------------------- */

/* Rotate right by n bits. n is always between 2 and 25 here, so neither
 * shift amount is 0 or 32 (shifting a 32-bit value by 32 is undefined). */
static uint32_t fs_rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

/* "Choose": for each bit, x selects y (x=1) or z (x=0). */
static uint32_t fs_ch(uint32_t x, uint32_t y, uint32_t z)
{
    return (x & y) ^ (~x & z);
}

/* "Majority": each output bit is the majority vote of the three inputs. */
static uint32_t fs_maj(uint32_t x, uint32_t y, uint32_t z)
{
    return (x & y) ^ (x & z) ^ (y & z);
}

/* Upper-case Sigma functions: used on the working variables a and e. */
static uint32_t fs_big_sigma0(uint32_t x)
{
    return fs_rotr32(x, 2) ^ fs_rotr32(x, 13) ^ fs_rotr32(x, 22);
}

static uint32_t fs_big_sigma1(uint32_t x)
{
    return fs_rotr32(x, 6) ^ fs_rotr32(x, 11) ^ fs_rotr32(x, 25);
}

/* Lower-case sigma functions: used to expand the message schedule.
 * Note the last term is a plain shift, not a rotation. */
static uint32_t fs_small_sigma0(uint32_t x)
{
    return fs_rotr32(x, 7) ^ fs_rotr32(x, 18) ^ (x >> 3);
}

static uint32_t fs_small_sigma1(uint32_t x)
{
    return fs_rotr32(x, 17) ^ fs_rotr32(x, 19) ^ (x >> 10);
}

/* ---- Byte order helpers (SHA-256 is defined big-endian) -------------- */

static uint32_t fs_load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void fs_store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* ---- Compression function (section 6.2.2) ---------------------------- */

/*
 * Message schedule word W[t] (section 6.2.2 step 1), computed on the fly.
 *
 * The specification lists W0..W63 as a 64-word array (256 bytes). But
 * W[t] only depends on W[t-2], W[t-7], W[t-15] and W[t-16] - all within
 * the last 16 words - so a 16-word ring buffer indexed with "t & 15" is
 * enough. That saves 192 bytes of stack, which matters on a small MCU.
 * When this runs for round t, w[t & 15] still holds W[t-16]; it is then
 * overwritten with W[t].
 */
static uint32_t fs_sha256_schedule(uint32_t w[16], const uint8_t *block,
                                   unsigned t)
{
    uint32_t wt;

    if (t < 16u) {
        /* The first 16 words are the block itself, read big-endian. */
        wt = fs_load_be32(&block[4u * t]);
    } else {
        /* The rest mix earlier words, so every input bit influences many
         * rounds. */
        wt = fs_small_sigma1(w[(t - 2u) & 15u]) + w[(t - 7u) & 15u] +
             fs_small_sigma0(w[(t - 15u) & 15u]) + w[t & 15u];
    }
    w[t & 15u] = wt;
    return wt;
}

/* Mix one 64-byte block into the running state. */
static void fs_sha256_compress(uint32_t state[8],
                               const uint8_t block[FS_SHA256_BLOCK_SIZE])
{
    uint32_t w[16]; /* ring buffer: the last 16 schedule words */
    uint32_t a, b, c, d, e, f, g, h;
    unsigned t;

    /* Step 1 (the message schedule) happens one word per round, inside
     * the loop below, via fs_sha256_schedule(). */

    /* Step 2: load the working variables from the current hash value. */
    a = state[0];
    b = state[1];
    c = state[2];
    d = state[3];
    e = state[4];
    f = state[5];
    g = state[6];
    h = state[7];

    /* Step 3: 64 rounds. Each round computes two temporaries and shifts
     * the eight variables down by one position. */
    for (t = 0; t < 64u; t++) {
        uint32_t t1 = h + fs_big_sigma1(e) + fs_ch(e, f, g) +
                      fs_sha256_k[t] + fs_sha256_schedule(w, block, t);
        uint32_t t2 = fs_big_sigma0(a) + fs_maj(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    /* Step 4: add the result back into the hash value. Without this
     * "feed-forward" the 64 rounds could simply be run backwards (they
     * are invertible once the message is known); with it, the
     * compression function becomes one-way. */
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

/* ---- Public streaming API ------------------------------------------- */

void fs_sha256_init(fs_sha256_ctx_t *ctx)
{
    unsigned i;

    for (i = 0; i < 8u; i++) {
        ctx->state[i] = fs_sha256_h0[i];
    }
    ctx->total_len = 0;
    ctx->block_len = 0;
}

void fs_sha256_update(fs_sha256_ctx_t *ctx, const uint8_t *data, size_t len)
{
    ctx->total_len += len;

    while (len > 0) {
        /* Copy as much as fits into the pending block. */
        size_t room = FS_SHA256_BLOCK_SIZE - ctx->block_len;
        size_t take = (len < room) ? len : room;
        size_t i;

        for (i = 0; i < take; i++) {
            ctx->block[ctx->block_len + i] = data[i];
        }
        ctx->block_len += take;
        data += take;
        len -= take;

        /* A full block is ready: compress it and start a new one. */
        if (ctx->block_len == FS_SHA256_BLOCK_SIZE) {
            fs_sha256_compress(ctx->state, ctx->block);
            ctx->block_len = 0;
        }
    }
}

void fs_sha256_final(fs_sha256_ctx_t *ctx,
                     uint8_t digest[FS_SHA256_DIGEST_SIZE])
{
    /* The message length in BITS goes into the last 8 bytes (5.1.1). */
    uint64_t bit_len = ctx->total_len * 8u;
    unsigned i;

    /* Padding step 1: a single '1' bit right after the message. */
    ctx->block[ctx->block_len++] = 0x80;

    /* If fewer than 8 bytes remain for the length field, fill this block
     * with zeros, compress it, and put the length in a fresh block. */
    if (ctx->block_len > FS_SHA256_BLOCK_SIZE - 8u) {
        while (ctx->block_len < FS_SHA256_BLOCK_SIZE) {
            ctx->block[ctx->block_len++] = 0;
        }
        fs_sha256_compress(ctx->state, ctx->block);
        ctx->block_len = 0;
    }

    /* Padding step 2: zeros up to byte 56. */
    while (ctx->block_len < FS_SHA256_BLOCK_SIZE - 8u) {
        ctx->block[ctx->block_len++] = 0;
    }

    /* Padding step 3: 64-bit big-endian bit length in bytes 56..63. */
    for (i = 0; i < 8u; i++) {
        ctx->block[63u - i] = (uint8_t)(bit_len >> (8u * i));
    }
    fs_sha256_compress(ctx->state, ctx->block);

    /* The digest is H0..H7 written out big-endian. */
    for (i = 0; i < 8u; i++) {
        fs_store_be32(&digest[4u * i], ctx->state[i]);
    }

    /* Wipe: the context can hold secret-derived data (e.g. inside HMAC),
     * and a wiped context cannot be reused by accident. */
    fs_secure_zero(ctx, sizeof *ctx);
}

void fs_sha256(const uint8_t *data, size_t len,
               uint8_t digest[FS_SHA256_DIGEST_SIZE])
{
    fs_sha256_ctx_t ctx;

    fs_sha256_init(&ctx);
    fs_sha256_update(&ctx, data, len);
    fs_sha256_final(&ctx, digest);
}
