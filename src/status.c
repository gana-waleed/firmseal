/*
 * status.c - names and descriptions for fs_status_t.
 *
 * Written as switch statements WITHOUT a default label on purpose: with
 * -Wall, GCC and Clang warn (and -Werror fails the build) if a new enum
 * value is added but not handled here. A lookup table would silently go
 * out of sync instead.
 */
#include "status.h"

const char *fs_status_name(fs_status_t status)
{
    switch (status) {
    case FS_OK:                     return "FS_OK";
    case FS_ERR_INVALID_ARG:        return "FS_ERR_INVALID_ARG";
    case FS_ERR_TRUNCATED:          return "FS_ERR_TRUNCATED";
    case FS_ERR_TRAILING_DATA:      return "FS_ERR_TRAILING_DATA";
    case FS_ERR_BAD_MAGIC:          return "FS_ERR_BAD_MAGIC";
    case FS_ERR_BAD_HEADER_VERSION: return "FS_ERR_BAD_HEADER_VERSION";
    case FS_ERR_BAD_RESERVED:       return "FS_ERR_BAD_RESERVED";
    case FS_ERR_UNKNOWN_FLAGS:      return "FS_ERR_UNKNOWN_FLAGS";
    case FS_ERR_SIZE_TOO_LARGE:     return "FS_ERR_SIZE_TOO_LARGE";
    case FS_ERR_AUTH_FAILED:        return "FS_ERR_AUTH_FAILED";
    case FS_ERR_ROLLBACK:           return "FS_ERR_ROLLBACK";
    case FS_ERR_FLASH_READ:         return "FS_ERR_FLASH_READ";
    case FS_ERR_MIN_VERSION_READ:   return "FS_ERR_MIN_VERSION_READ";
    case FS_ERR_MIN_VERSION_WRITE:  return "FS_ERR_MIN_VERSION_WRITE";
    case FS_ERR_BUFFER_TOO_SMALL:   return "FS_ERR_BUFFER_TOO_SMALL";
    }
    /* Only reachable if a corrupted value outside the enum is passed. */
    return "FS_ERR_UNKNOWN";
}

const char *fs_status_describe(fs_status_t status)
{
    switch (status) {
    case FS_OK:
        return "ok";
    case FS_ERR_INVALID_ARG:
        return "invalid argument or configuration";
    case FS_ERR_TRUNCATED:
        return "image shorter than its header claims";
    case FS_ERR_TRAILING_DATA:
        return "unexpected bytes after the payload";
    case FS_ERR_BAD_MAGIC:
        return "no FirmSeal image here: bad magic or erased flash";
    case FS_ERR_BAD_HEADER_VERSION:
        return "unsupported header format version";
    case FS_ERR_BAD_RESERVED:
        return "reserved header bytes are not zero";
    case FS_ERR_UNKNOWN_FLAGS:
        return "unknown flag bits set";
    case FS_ERR_SIZE_TOO_LARGE:
        return "payload size larger than the slot";
    case FS_ERR_AUTH_FAILED:
        return "HMAC tag mismatch: tampered image or wrong key";
    case FS_ERR_ROLLBACK:
        return "version older than the anti-rollback minimum";
    case FS_ERR_FLASH_READ:
        return "flash read failed";
    case FS_ERR_MIN_VERSION_READ:
        return "could not read the anti-rollback counter";
    case FS_ERR_MIN_VERSION_WRITE:
        return "could not raise the anti-rollback counter";
    case FS_ERR_BUFFER_TOO_SMALL:
        return "output buffer too small";
    }
    return "unknown status code";
}
