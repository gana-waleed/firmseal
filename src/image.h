/*
 * image.h - the FirmSeal signed image format.
 *
 * An image is a fixed 64-byte header followed by the firmware payload.
 * Every integer is stored LITTLE-ENDIAN and every field is read and written
 * byte by byte, so the format never depends on the CPU's endianness or on
 * how a compiler lays out (pads) a C struct.
 *
 *   offset  size  field           meaning
 *   ------  ----  --------------  --------------------------------------
 *        0     4  magic           ASCII "FSEL"
 *        4     4  header_version  layout version, currently 1
 *        8     4  fw_version      monotonic firmware version (rollback)
 *       12     4  payload_size    number of payload bytes after header
 *       16     4  flags           must be 0 in header version 1
 *       20    12  reserved        must be 0
 *       32    32  tag             HMAC-SHA256(key, bytes 0..31 || payload)
 *       64     n  payload         the firmware itself
 *
 * The tag sits at the END of the header, so "header without tag" is simply
 * the first 32 bytes, and every other header field is covered by the MAC.
 */
#ifndef FS_IMAGE_H
#define FS_IMAGE_H

#include <stddef.h>
#include <stdint.h>

#include "status.h"

#define FS_IMAGE_HEADER_SIZE    64u
#define FS_IMAGE_HEADER_VERSION 1u
#define FS_IMAGE_KEY_SIZE       32u /* HMAC-SHA256 key, 256 bits */
#define FS_IMAGE_TAG_SIZE       32u

/* Field offsets inside the header. */
#define FS_IMAGE_OFF_MAGIC          0u
#define FS_IMAGE_OFF_HEADER_VERSION 4u
#define FS_IMAGE_OFF_FW_VERSION     8u
#define FS_IMAGE_OFF_PAYLOAD_SIZE   12u
#define FS_IMAGE_OFF_FLAGS          16u
#define FS_IMAGE_OFF_RESERVED       20u
#define FS_IMAGE_OFF_TAG            32u

#define FS_IMAGE_MAGIC_SIZE    4u
#define FS_IMAGE_RESERVED_SIZE 12u

/* Flag bits this version of the parser understands: none yet. Any set bit
 * is rejected ("must understand" semantics): if a future version adds,
 * say, an "encrypted payload" flag, an old bootloader must refuse the image
 * instead of jumping into ciphertext. The cast keeps the mask 32 bits wide
 * even where int is 16 bits (AVR). */
#define FS_IMAGE_FLAGS_KNOWN ((uint32_t)0)

/* The header fields after decoding. magic and reserved are not stored:
 * they have exactly one valid value, which the parser checks. */
typedef struct {
    uint32_t header_version;
    uint32_t fw_version;
    uint32_t payload_size;
    uint32_t flags;
    uint8_t  tag[FS_IMAGE_TAG_SIZE];
} fs_image_header_t;

/* ---- Device side ----------------------------------------------------- */

/* Extract the fields from 64 raw header bytes. No validation at all: use
 * this only to DISPLAY a header (the host 'inspect' command). */
void fs_image_decode_header(const uint8_t raw[FS_IMAGE_HEADER_SIZE],
                            fs_image_header_t *out);

/* Decode AND validate a header: magic, header version, reserved bytes,
 * flags, and payload_size <= max_payload. Pass
 * max_payload = slot_size - FS_IMAGE_HEADER_SIZE; expressing the limit
 * this way means no "header + payload" addition that could overflow.
 * On error *out is left untouched. */
fs_status_t fs_image_parse_header(const uint8_t raw[FS_IMAGE_HEADER_SIZE],
                                  uint32_t max_payload,
                                  fs_image_header_t *out);

/* Serialise a header (magic and zero reserved bytes are filled in). */
void fs_image_encode_header(const fs_image_header_t *hdr,
                            uint8_t raw[FS_IMAGE_HEADER_SIZE]);

/* ---- Host side (whole image in RAM: signing tool, tests) ------------- */

/* tag = HMAC-SHA256(key, raw_header[0..31] || payload). */
void fs_image_compute_tag(const uint8_t key[FS_IMAGE_KEY_SIZE],
                          const uint8_t raw_header[FS_IMAGE_HEADER_SIZE],
                          const uint8_t *payload, uint32_t payload_size,
                          uint8_t tag[FS_IMAGE_TAG_SIZE]);

/* Build header + payload + tag into out[0..out_cap). On success *out_len
 * is FS_IMAGE_HEADER_SIZE + payload_size. payload and out must not
 * overlap. */
fs_status_t fs_image_sign(const uint8_t key[FS_IMAGE_KEY_SIZE],
                          uint32_t fw_version,
                          const uint8_t *payload, uint32_t payload_size,
                          uint8_t *out, size_t out_cap, size_t *out_len);

/* Strictly check a complete image held in memory: header rules, exact
 * length (no missing and no extra bytes) and the HMAC tag (compared in
 * constant time). out_hdr may be NULL; it is written only on FS_OK.
 * Does NOT apply the anti-rollback rule - that is device policy. */
fs_status_t fs_image_verify_buffer(const uint8_t key[FS_IMAGE_KEY_SIZE],
                                   const uint8_t *image, size_t image_len,
                                   uint32_t max_payload,
                                   fs_image_header_t *out_hdr);

#endif /* FS_IMAGE_H */
