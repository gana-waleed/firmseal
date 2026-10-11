/*
 * image.c - encode, parse and authenticate FirmSeal images.
 *
 * Parsing rule of thumb: treat every byte as attacker-controlled until the
 * tag has been checked. So each field is validated before it is used, and
 * the size check is written so it cannot overflow.
 */
#include "image.h"
#include "crypto/ct.h"
#include "crypto/hmac_sha256.h"

static const uint8_t fs_image_magic[FS_IMAGE_MAGIC_SIZE] = {
    'F', 'S', 'E', 'L'
};

/* ---- Little-endian helpers ------------------------------------------ */

/* Assemble a uint32_t from 4 bytes, least significant byte first. Each
 * byte is cast to uint32_t before shifting (see sha256.c for why). */
static uint32_t fs_load_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void fs_store_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* ---- Device side ----------------------------------------------------- */

void fs_image_decode_header(const uint8_t raw[FS_IMAGE_HEADER_SIZE],
                            fs_image_header_t *out)
{
    unsigned i;

    out->header_version = fs_load_le32(&raw[FS_IMAGE_OFF_HEADER_VERSION]);
    out->fw_version     = fs_load_le32(&raw[FS_IMAGE_OFF_FW_VERSION]);
    out->payload_size   = fs_load_le32(&raw[FS_IMAGE_OFF_PAYLOAD_SIZE]);
    out->flags          = fs_load_le32(&raw[FS_IMAGE_OFF_FLAGS]);
    for (i = 0; i < FS_IMAGE_TAG_SIZE; i++) {
        out->tag[i] = raw[FS_IMAGE_OFF_TAG + i];
    }
}

fs_status_t fs_image_parse_header(const uint8_t raw[FS_IMAGE_HEADER_SIZE],
                                  uint32_t max_payload,
                                  fs_image_header_t *out)
{
    fs_image_header_t hdr;
    unsigned i;

    if (raw == NULL || out == NULL) {
        return FS_ERR_INVALID_ARG;
    }

    /* 1. Is this a FirmSeal image at all? Erased NOR flash reads 0xFF,
     *    so an empty slot fails here. */
    for (i = 0; i < FS_IMAGE_MAGIC_SIZE; i++) {
        if (raw[FS_IMAGE_OFF_MAGIC + i] != fs_image_magic[i]) {
            return FS_ERR_BAD_MAGIC;
        }
    }

    fs_image_decode_header(raw, &hdr);

    /* 2. Do we know this layout? Never guess at an unknown format. */
    if (hdr.header_version != FS_IMAGE_HEADER_VERSION) {
        return FS_ERR_BAD_HEADER_VERSION;
    }

    /* 3. Reserved bytes must be zero, so a future version can give them a
     *    meaning without old parsers misreading them. */
    for (i = 0; i < FS_IMAGE_RESERVED_SIZE; i++) {
        if (raw[FS_IMAGE_OFF_RESERVED + i] != 0u) {
            return FS_ERR_BAD_RESERVED;
        }
    }

    /* 4. Reject any flag we do not understand. */
    if ((hdr.flags & (uint32_t)~FS_IMAGE_FLAGS_KNOWN) != 0u) {
        return FS_ERR_UNKNOWN_FLAGS;
    }

    /* 5. The payload must fit in the slot. Comparing against
     *    max_payload (= slot_size - header_size, computed by the caller
     *    from trusted configuration) avoids "64 + payload_size", which
     *    would wrap around for payload_size close to 0xFFFFFFFF. */
    if (hdr.payload_size > max_payload) {
        return FS_ERR_SIZE_TOO_LARGE;
    }

    *out = hdr;
    return FS_OK;
}

void fs_image_encode_header(const fs_image_header_t *hdr,
                            uint8_t raw[FS_IMAGE_HEADER_SIZE])
{
    unsigned i;

    /* Start from all zeros: this produces the zero reserved bytes. */
    for (i = 0; i < FS_IMAGE_HEADER_SIZE; i++) {
        raw[i] = 0;
    }
    for (i = 0; i < FS_IMAGE_MAGIC_SIZE; i++) {
        raw[FS_IMAGE_OFF_MAGIC + i] = fs_image_magic[i];
    }
    fs_store_le32(&raw[FS_IMAGE_OFF_HEADER_VERSION], hdr->header_version);
    fs_store_le32(&raw[FS_IMAGE_OFF_FW_VERSION], hdr->fw_version);
    fs_store_le32(&raw[FS_IMAGE_OFF_PAYLOAD_SIZE], hdr->payload_size);
    fs_store_le32(&raw[FS_IMAGE_OFF_FLAGS], hdr->flags);
    for (i = 0; i < FS_IMAGE_TAG_SIZE; i++) {
        raw[FS_IMAGE_OFF_TAG + i] = hdr->tag[i];
    }
}

/* ---- Host side ------------------------------------------------------- */

void fs_image_compute_tag(const uint8_t key[FS_IMAGE_KEY_SIZE],
                          const uint8_t raw_header[FS_IMAGE_HEADER_SIZE],
                          const uint8_t *payload, uint32_t payload_size,
                          uint8_t tag[FS_IMAGE_TAG_SIZE])
{
    fs_hmac_sha256_ctx_t mac;

    fs_hmac_sha256_init(&mac, key, FS_IMAGE_KEY_SIZE);
    /* MAC input = header without the tag field || payload. */
    fs_hmac_sha256_update(&mac, raw_header, FS_IMAGE_OFF_TAG);
    fs_hmac_sha256_update(&mac, payload, payload_size);
    fs_hmac_sha256_final(&mac, tag);
}

fs_status_t fs_image_sign(const uint8_t key[FS_IMAGE_KEY_SIZE],
                          uint32_t fw_version,
                          const uint8_t *payload, uint32_t payload_size,
                          uint8_t *out, size_t out_cap, size_t *out_len)
{
    fs_image_header_t hdr;
    uint32_t i;

    if (key == NULL || out == NULL || out_len == NULL ||
        (payload == NULL && payload_size != 0u)) {
        return FS_ERR_INVALID_ARG;
    }
    /* The total image size must itself fit in 32 bits. */
    if (payload_size > UINT32_MAX - FS_IMAGE_HEADER_SIZE) {
        return FS_ERR_SIZE_TOO_LARGE;
    }
    /* Written as a subtraction so it cannot overflow either. */
    if (out_cap < FS_IMAGE_HEADER_SIZE ||
        out_cap - FS_IMAGE_HEADER_SIZE < payload_size) {
        return FS_ERR_BUFFER_TOO_SMALL;
    }

    hdr.header_version = FS_IMAGE_HEADER_VERSION;
    hdr.fw_version     = fw_version;
    hdr.payload_size   = payload_size;
    hdr.flags          = 0;
    for (i = 0; i < FS_IMAGE_TAG_SIZE; i++) {
        hdr.tag[i] = 0; /* placeholder: the tag is not part of its own input */
    }
    fs_image_encode_header(&hdr, out);

    for (i = 0; i < payload_size; i++) {
        out[FS_IMAGE_HEADER_SIZE + i] = payload[i];
    }

    /* Compute the tag over the bytes exactly as they will be stored, and
     * write it into the tag field. */
    fs_image_compute_tag(key, out, &out[FS_IMAGE_HEADER_SIZE], payload_size,
                         &out[FS_IMAGE_OFF_TAG]);

    *out_len = (size_t)FS_IMAGE_HEADER_SIZE + payload_size;
    return FS_OK;
}

fs_status_t fs_image_verify_buffer(const uint8_t key[FS_IMAGE_KEY_SIZE],
                                   const uint8_t *image, size_t image_len,
                                   uint32_t max_payload,
                                   fs_image_header_t *out_hdr)
{
    fs_image_header_t hdr;
    uint8_t expected[FS_IMAGE_TAG_SIZE];
    size_t available;
    fs_status_t status;

    if (key == NULL || image == NULL) {
        return FS_ERR_INVALID_ARG;
    }
    /* Never read a header field before knowing the header is there. */
    if (image_len < FS_IMAGE_HEADER_SIZE) {
        return FS_ERR_TRUNCATED;
    }
    status = fs_image_parse_header(image, max_payload, &hdr);
    if (status != FS_OK) {
        return status;
    }

    /* The file must contain exactly the payload the header announces. */
    available = image_len - FS_IMAGE_HEADER_SIZE;
    if (available < hdr.payload_size) {
        return FS_ERR_TRUNCATED;
    }
    if (available > hdr.payload_size) {
        return FS_ERR_TRAILING_DATA;
    }

    /* Recompute the tag and compare in constant time. */
    fs_image_compute_tag(key, image, &image[FS_IMAGE_HEADER_SIZE],
                         hdr.payload_size, expected);
    if (!fs_ct_equal(expected, hdr.tag, FS_IMAGE_TAG_SIZE)) {
        status = FS_ERR_AUTH_FAILED;
    }
    /* On failure 'expected' is the CORRECT tag for a forged image; do not
     * leave it lying around in memory. */
    fs_secure_zero(expected, sizeof expected);

    if (status == FS_OK && out_hdr != NULL) {
        *out_hdr = hdr;
    }
    return status;
}
