/*
 * status.h - result codes shared by every FirmSeal module.
 *
 * Every fallible function returns an fs_status_t. FS_OK is 0 so that
 * "if (status != FS_OK)" reads naturally, and every failure has its own
 * code so a log line or a failing test says exactly what was rejected.
 */
#ifndef FS_STATUS_H
#define FS_STATUS_H

typedef enum {
    FS_OK = 0,
    FS_ERR_INVALID_ARG,        /* NULL pointer or impossible configuration */
    FS_ERR_TRUNCATED,          /* fewer bytes present than the header claims */
    FS_ERR_TRAILING_DATA,      /* host-side: extra bytes after the payload */
    FS_ERR_BAD_MAGIC,          /* not "FSEL" (e.g. erased or foreign data) */
    FS_ERR_BAD_HEADER_VERSION, /* header layout version we do not know */
    FS_ERR_BAD_RESERVED,       /* reserved header bytes are not zero */
    FS_ERR_UNKNOWN_FLAGS,      /* a flag bit we do not understand is set */
    FS_ERR_SIZE_TOO_LARGE,     /* payload_size does not fit in the slot */
    FS_ERR_AUTH_FAILED,        /* HMAC tag mismatch: tampered or wrong key */
    FS_ERR_ROLLBACK,           /* firmware version below stored minimum */
    FS_ERR_FLASH_READ,         /* HAL could not read flash */
    FS_ERR_MIN_VERSION_READ,   /* HAL could not read the rollback counter */
    FS_ERR_MIN_VERSION_WRITE,  /* HAL could not raise the rollback counter */
    FS_ERR_BUFFER_TOO_SMALL    /* host-side: output buffer too small */
} fs_status_t;

/* Enum identifier as a string, e.g. "FS_ERR_AUTH_FAILED". */
const char *fs_status_name(fs_status_t status);

/* Short human-readable explanation, e.g. "tag mismatch (...)". */
const char *fs_status_describe(fs_status_t status);

#endif /* FS_STATUS_H */
