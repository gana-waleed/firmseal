/*
 * firmseal.c - host-side tool: generate keys, sign, verify and inspect
 * FirmSeal firmware images.
 *
 *   firmseal keygen OUT.key
 *   firmseal sign --key K --version N IN.bin OUT.img
 *   firmseal verify --key K IMG
 *   firmseal inspect IMG
 *
 * Host-only code: uses the C library and POSIX (open() with permissions,
 * /dev/urandom). The image logic itself lives in src/image.c and is the
 * same code the device uses to parse headers.
 *
 * Exit codes: 0 success, 1 image rejected / operation failed, 2 usage.
 */
#define _POSIX_C_SOURCE 200809L /* for open(), fdopen() */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "crypto/ct.h"
#include "image.h"

#define FS_TOOL_MAX_FILE  (64ul * 1024ul * 1024ul) /* refuse files > 64 MiB */
#define FS_TOOL_KEY_HEX   (2u * FS_IMAGE_KEY_SIZE)
#define FS_EXIT_OK        0
#define FS_EXIT_FAIL      1
#define FS_EXIT_USAGE     2

/* ---- Help ------------------------------------------------------------ */

static void fs_usage(FILE *out)
{
    fprintf(out,
        "firmseal - sign and verify firmware images for the FirmSeal "
        "bootloader\n"
        "\n"
        "usage:\n"
        "  firmseal keygen OUT.key\n"
        "      Create a new random 256-bit HMAC key (64 hex characters)\n"
        "      from /dev/urandom. The file is created with mode 0600 and is\n"
        "      never overwritten.\n"
        "\n"
        "  firmseal sign --key KEY --version N IN.bin OUT.img\n"
        "      Wrap the raw firmware IN.bin in a 64-byte FirmSeal header\n"
        "      with firmware version N (0..4294967295) and an\n"
        "      HMAC-SHA256 tag, and write the result to OUT.img.\n"
        "\n"
        "  firmseal verify --key KEY IMG\n"
        "      Check the header rules, the exact length and the tag.\n"
        "      Exit status 0 if the image is authentic, 1 if rejected.\n"
        "\n"
        "  firmseal inspect IMG\n"
        "      Print the header fields. Does NOT need the key and does NOT\n"
        "      check the tag - use 'verify' for that.\n"
        "\n"
        "  firmseal help | --help | -h\n"
        "      Show this text.\n"
        "\n"
        "Security note: whoever holds KEY can sign firmware that devices\n"
        "will accept. Keep it out of version control.\n");
}

/* ---- File helpers ---------------------------------------------------- */

/* Read a whole file into a malloc'd buffer (host side, so malloc is fine).
 * Returns NULL and prints an error on failure. */
static uint8_t *fs_read_file(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    uint8_t *buf = NULL;
    size_t cap = 0;
    size_t len = 0;

    if (f == NULL) {
        fprintf(stderr, "firmseal: cannot open %s: %s\n", path,
                strerror(errno));
        return NULL;
    }
    for (;;) {
        size_t n;
        if (len == cap) {
            size_t new_cap = cap ? cap * 2u : 4096u;
            uint8_t *bigger;
            if (cap >= FS_TOOL_MAX_FILE) {
                fprintf(stderr, "firmseal: %s is too large (limit %lu "
                                "bytes)\n", path, FS_TOOL_MAX_FILE);
                free(buf);
                fclose(f);
                return NULL;
            }
            bigger = (uint8_t *)realloc(buf, new_cap);
            if (bigger == NULL) {
                fprintf(stderr, "firmseal: out of memory\n");
                free(buf);
                fclose(f);
                return NULL;
            }
            buf = bigger;
            cap = new_cap;
        }
        n = fread(&buf[len], 1, cap - len, f);
        len += n;
        if (n == 0) {
            break;
        }
    }
    if (ferror(f)) {
        fprintf(stderr, "firmseal: error reading %s\n", path);
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *out_len = len;
    return buf;
}

static int fs_write_file(const char *path, const uint8_t *data, size_t len)
{
    FILE *f = fopen(path, "wb");

    if (f == NULL) {
        fprintf(stderr, "firmseal: cannot create %s: %s\n", path,
                strerror(errno));
        return -1;
    }
    if (fwrite(data, 1, len, f) != len || fclose(f) != 0) {
        fprintf(stderr, "firmseal: error writing %s\n", path);
        return -1;
    }
    return 0;
}

/* ---- Key handling ---------------------------------------------------- */

static int fs_hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/* Load a key file: exactly 64 hex characters, optionally followed by
 * whitespace (e.g. a trailing newline). Anything else is an error, so a
 * truncated or corrupted key file can never be used by mistake. */
static int fs_load_key(const char *path, uint8_t key[FS_IMAGE_KEY_SIZE])
{
    size_t len = 0;
    uint8_t *text = fs_read_file(path, &len);
    size_t i;
    int ok = 1;

    if (text == NULL) {
        return -1;
    }
    if (len < FS_TOOL_KEY_HEX) {
        ok = 0;
    }
    for (i = 0; ok && i < FS_IMAGE_KEY_SIZE; i++) {
        int hi = fs_hex_value((char)text[2u * i]);
        int lo = fs_hex_value((char)text[2u * i + 1u]);
        if (hi < 0 || lo < 0) {
            ok = 0;
        } else {
            key[i] = (uint8_t)((hi << 4) | lo);
        }
    }
    for (i = FS_TOOL_KEY_HEX; ok && i < len; i++) {
        if (text[i] != '\n' && text[i] != '\r' && text[i] != ' ' &&
            text[i] != '\t') {
            ok = 0;
        }
    }
    fs_secure_zero(text, len);
    free(text);
    if (!ok) {
        fs_secure_zero(key, FS_IMAGE_KEY_SIZE);
        fprintf(stderr, "firmseal: %s is not a valid key file "
                        "(expected 64 hex characters)\n", path);
        return -1;
    }
    return 0;
}

static int fs_cmd_keygen(const char *path)
{
    uint8_t key[FS_IMAGE_KEY_SIZE];
    FILE *rng;
    FILE *out;
    int fd;
    size_t i;
    int ok;

    rng = fopen("/dev/urandom", "rb");
    if (rng == NULL || fread(key, 1, sizeof key, rng) != sizeof key) {
        fprintf(stderr, "firmseal: cannot read /dev/urandom\n");
        if (rng != NULL) {
            fclose(rng);
        }
        return FS_EXIT_FAIL;
    }
    fclose(rng);

    /* O_EXCL: refuse to overwrite an existing key (that would silently
     * orphan every device provisioned with it). Mode 0600: only the owner
     * may read the secret. */
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        fprintf(stderr, "firmseal: cannot create %s: %s\n", path,
                strerror(errno));
        fs_secure_zero(key, sizeof key);
        return FS_EXIT_FAIL;
    }
    out = fdopen(fd, "w");
    if (out == NULL) {
        fprintf(stderr, "firmseal: cannot open %s for writing\n", path);
        fs_secure_zero(key, sizeof key);
        return FS_EXIT_FAIL;
    }
    ok = 1;
    for (i = 0; i < sizeof key; i++) {
        if (fprintf(out, "%02x", key[i]) != 2) {
            ok = 0;
        }
    }
    if (fputc('\n', out) == EOF) {
        ok = 0;
    }
    if (fclose(out) != 0) {
        ok = 0;
    }
    fs_secure_zero(key, sizeof key);
    if (!ok) {
        fprintf(stderr, "firmseal: error writing %s\n", path);
        return FS_EXIT_FAIL;
    }
    printf("wrote new 256-bit key to %s (mode 0600)\n", path);
    printf("keep it secret: anyone with this file can sign firmware\n");
    return FS_EXIT_OK;
}

/* ---- Argument parsing ------------------------------------------------ */

/* Parse a decimal uint32. Rejects empty strings, signs, junk and values
 * above 4294967295 (strtoul alone would silently accept "-1" or "12abc"). */
static int fs_parse_u32(const char *s, uint32_t *out)
{
    unsigned long value = 0;
    const char *p = s;

    if (*p == '\0') {
        return -1;
    }
    for (; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return -1;
        }
        value = value * 10ul + (unsigned long)(*p - '0');
        if (value > 0xfffffffful) {
            return -1;
        }
    }
    *out = (uint32_t)value;
    return 0;
}

/* Options shared by sign/verify. Positional arguments are collected in
 * order into pos[]. */
typedef struct {
    const char *key_path;
    const char *version_text;
    const char *pos[2];
    int         npos;
} fs_args_t;

static int fs_parse_args(int argc, char **argv, int allow_version,
                         int want_pos, fs_args_t *a)
{
    int i;

    memset(a, 0, sizeof *a);
    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            a->key_path = argv[++i];
        } else if (allow_version && strcmp(argv[i], "--version") == 0 &&
                   i + 1 < argc) {
            a->version_text = argv[++i];
        } else if (argv[i][0] == '-' && argv[i][1] != '\0') {
            fprintf(stderr, "firmseal: unknown or incomplete option '%s'\n",
                    argv[i]);
            return -1;
        } else if (a->npos < 2) {
            a->pos[a->npos++] = argv[i];
        } else {
            fprintf(stderr, "firmseal: too many arguments\n");
            return -1;
        }
    }
    if (a->npos != want_pos || a->key_path == NULL ||
        (allow_version && a->version_text == NULL)) {
        fprintf(stderr, "firmseal: missing arguments\n");
        return -1;
    }
    return 0;
}

/* ---- Commands -------------------------------------------------------- */

static int fs_cmd_sign(int argc, char **argv)
{
    fs_args_t a;
    uint8_t key[FS_IMAGE_KEY_SIZE];
    uint32_t version;
    uint8_t *payload;
    uint8_t *image;
    size_t payload_len = 0;
    size_t image_len = 0;
    fs_status_t st;
    int rc = FS_EXIT_FAIL;

    if (fs_parse_args(argc, argv, 1, 2, &a) != 0) {
        fprintf(stderr, "usage: firmseal sign --key KEY --version N "
                        "IN.bin OUT.img\n");
        return FS_EXIT_USAGE;
    }
    if (fs_parse_u32(a.version_text, &version) != 0) {
        fprintf(stderr, "firmseal: --version must be a decimal number "
                        "0..4294967295\n");
        return FS_EXIT_USAGE;
    }
    if (fs_load_key(a.key_path, key) != 0) {
        return FS_EXIT_FAIL;
    }
    payload = fs_read_file(a.pos[0], &payload_len);
    if (payload == NULL) {
        fs_secure_zero(key, sizeof key);
        return FS_EXIT_FAIL;
    }

    image = (uint8_t *)malloc(payload_len + FS_IMAGE_HEADER_SIZE);
    if (image == NULL) {
        fprintf(stderr, "firmseal: out of memory\n");
    } else {
        st = fs_image_sign(key, version, payload, (uint32_t)payload_len,
                           image, payload_len + FS_IMAGE_HEADER_SIZE,
                           &image_len);
        if (st != FS_OK) {
            fprintf(stderr, "firmseal: signing failed: %s\n",
                    fs_status_name(st));
        } else if (fs_write_file(a.pos[1], image, image_len) == 0) {
            printf("signed %s -> %s: version %lu, payload %lu bytes, "
                   "image %lu bytes\n", a.pos[0], a.pos[1],
                   (unsigned long)version, (unsigned long)payload_len,
                   (unsigned long)image_len);
            rc = FS_EXIT_OK;
        }
        free(image);
    }
    free(payload);
    fs_secure_zero(key, sizeof key);
    return rc;
}

static int fs_cmd_verify(int argc, char **argv)
{
    fs_args_t a;
    uint8_t key[FS_IMAGE_KEY_SIZE];
    fs_image_header_t hdr;
    uint8_t *image;
    size_t image_len = 0;
    fs_status_t st;

    if (fs_parse_args(argc, argv, 0, 1, &a) != 0) {
        fprintf(stderr, "usage: firmseal verify --key KEY IMG\n");
        return FS_EXIT_USAGE;
    }
    if (fs_load_key(a.key_path, key) != 0) {
        return FS_EXIT_FAIL;
    }
    image = fs_read_file(a.pos[0], &image_len);
    if (image == NULL) {
        fs_secure_zero(key, sizeof key);
        return FS_EXIT_FAIL;
    }

    /* No slot on the host, so the only size limit is the format's own. */
    st = fs_image_verify_buffer(key, image, image_len,
                                UINT32_MAX - FS_IMAGE_HEADER_SIZE, &hdr);
    free(image);
    fs_secure_zero(key, sizeof key);

    if (st != FS_OK) {
        printf("REJECTED %s: %s (%s)\n", a.pos[0], fs_status_name(st),
               fs_status_describe(st));
        return FS_EXIT_FAIL;
    }
    printf("OK %s: authentic, firmware version %lu, payload %lu bytes\n",
           a.pos[0], (unsigned long)hdr.fw_version,
           (unsigned long)hdr.payload_size);
    return FS_EXIT_OK;
}

static int fs_cmd_inspect(const char *path)
{
    fs_image_header_t hdr;
    uint8_t *image;
    size_t image_len = 0;
    fs_status_t st;
    unsigned i;

    image = fs_read_file(path, &image_len);
    if (image == NULL) {
        return FS_EXIT_FAIL;
    }
    if (image_len < FS_IMAGE_HEADER_SIZE) {
        printf("%s: only %lu bytes, shorter than the %u-byte header\n", path,
               (unsigned long)image_len, FS_IMAGE_HEADER_SIZE);
        free(image);
        return FS_EXIT_FAIL;
    }

    fs_image_decode_header(image, &hdr);
    printf("file            : %s (%lu bytes)\n", path,
           (unsigned long)image_len);
    printf("magic           : ");
    for (i = 0; i < FS_IMAGE_MAGIC_SIZE; i++) {
        unsigned char c = image[FS_IMAGE_OFF_MAGIC + i];
        putchar((c >= 0x20 && c < 0x7f) ? c : '.');
    }
    printf("\n");
    printf("header version  : %lu\n", (unsigned long)hdr.header_version);
    printf("firmware version: %lu\n", (unsigned long)hdr.fw_version);
    printf("payload size    : %lu bytes\n", (unsigned long)hdr.payload_size);
    printf("flags           : 0x%08lx\n", (unsigned long)hdr.flags);
    printf("tag             : ");
    for (i = 0; i < FS_IMAGE_TAG_SIZE; i++) {
        printf("%02x", hdr.tag[i]);
    }
    printf("\n");

    st = fs_image_parse_header(image, UINT32_MAX - FS_IMAGE_HEADER_SIZE,
                               &hdr);
    printf("header check    : %s\n", st == FS_OK ? "OK" : fs_status_name(st));
    if (st == FS_OK) {
        size_t expected = (size_t)FS_IMAGE_HEADER_SIZE + hdr.payload_size;
        printf("length check    : %s\n",
               image_len == expected ? "OK"
               : image_len < expected ? "TRUNCATED" : "TRAILING DATA");
    }
    printf("tag check       : NOT verified (inspect has no key; "
           "use 'firmseal verify')\n");
    free(image);
    return st == FS_OK ? FS_EXIT_OK : FS_EXIT_FAIL;
}

int main(int argc, char **argv)
{
    const char *cmd;

    if (argc < 2) {
        fs_usage(stderr);
        return FS_EXIT_USAGE;
    }
    cmd = argv[1];

    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "--help") == 0 ||
        strcmp(cmd, "-h") == 0) {
        fs_usage(stdout);
        return FS_EXIT_OK;
    }
    if (strcmp(cmd, "keygen") == 0) {
        if (argc != 3) {
            fprintf(stderr, "usage: firmseal keygen OUT.key\n");
            return FS_EXIT_USAGE;
        }
        return fs_cmd_keygen(argv[2]);
    }
    if (strcmp(cmd, "sign") == 0) {
        return fs_cmd_sign(argc - 2, argv + 2);
    }
    if (strcmp(cmd, "verify") == 0) {
        return fs_cmd_verify(argc - 2, argv + 2);
    }
    if (strcmp(cmd, "inspect") == 0) {
        if (argc != 3) {
            fprintf(stderr, "usage: firmseal inspect IMG\n");
            return FS_EXIT_USAGE;
        }
        return fs_cmd_inspect(argv[2]);
    }

    fprintf(stderr, "firmseal: unknown command '%s'\n\n", cmd);
    fs_usage(stderr);
    return FS_EXIT_USAGE;
}
