/*
 * ct.h - constant-time comparison and secure wiping.
 *
 * Two small helpers that every piece of crypto code ends up needing:
 *
 *  fs_ct_equal()    compare secrets (MAC tags) without leaking, through the
 *                   running time, WHERE the first difference is.
 *  fs_secure_zero() erase keys and key-derived data in a way the compiler
 *                   is not allowed to optimise away.
 */
#ifndef FS_CT_H
#define FS_CT_H

#include <stddef.h>
#include <stdint.h>

/* Return 1 if the len bytes at a and b are equal, 0 otherwise.
 * The running time depends only on len, never on the data. */
int fs_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

/* Overwrite len bytes at buf with zeros. Unlike memset(), the stores go
 * through a volatile pointer, so the compiler must perform them even when
 * the buffer is never read again ("dead store elimination" cannot remove
 * them). */
void fs_secure_zero(void *buf, size_t len);

#endif /* FS_CT_H */
