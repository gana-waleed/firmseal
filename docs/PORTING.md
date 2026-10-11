# Porting FirmSeal to a real microcontroller

> **Honesty first:** FirmSeal has only been built and tested on the host simulator (x86-64 Linux). The code below has **not** been compiled for or run on any of these chips. It shows the shape of a port, based on how these families are documented to work. Expect to adapt names to your exact part and SDK version, and read your chip's reference manual for the protection features.

## 1. What you have to provide

The library talks to the board only through `fs_hal_t` (`src/boot.h`):

```c
typedef struct {
    void *ctx;
    int  (*flash_read)(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len);
    int  (*min_version_read)(void *ctx, uint32_t *min_version);
    int  (*min_version_write)(void *ctx, uint32_t min_version);
    void (*log)(void *ctx, const char *line);     /* optional, may be NULL */
} fs_hal_t;
```

Every function returns `0` on success and non-zero on failure. On failure the bootloader fails closed: it does not boot that slot, or it boots nothing if the counter cannot be read.

You also fill in an `fs_boot_config_t` with the slot offsets, the slot size, a pointer to the 32-byte key and the preferred slot.

A typical bootloader `main()`:

```c
int main(void)
{
    fs_hal_t hal = { NULL, board_flash_read, board_min_read,
                     board_min_write, board_uart_log };
    fs_boot_config_t cfg;
    fs_boot_decision_t d;

    board_init_clocks_and_uart();
    cfg.slot_offset[FS_SLOT_A] = SLOT_A_OFFSET;
    cfg.slot_offset[FS_SLOT_B] = SLOT_B_OFFSET;
    cfg.slot_size = SLOT_SIZE;
    cfg.key = board_get_key();           /* see section 3 */
    cfg.preferred_slot = FS_SLOT_A;

    if (fs_boot_select(&hal, &cfg, &d) == FS_BOOT_RECOVERY) {
        board_recovery_mode();           /* e.g. wait for a new image on UART/USB */
    }
    board_jump_to(d.payload_offset);     /* see section 4; never returns */
}
```

Build the device sources (`src/crypto/*.c src/status.c src/image.c src/boot.c`) with your cross-compiler. They only need `<stdint.h>` and `<stddef.h>`. Link with `-Wl,--gc-sections` (and compile with `-ffunction-sections -fdata-sections`) so the host-only helpers in `image.c` (`fs_image_sign`, `fs_image_verify_buffer`, ...) are dropped.

## 2. Implementing the HAL

### 2.1 `flash_read`

On most MCUs internal flash is **memory-mapped**, so a read is a bounds-checked copy:

```c
static int board_flash_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    const uint8_t *base = (const uint8_t *)FLASH_APP_BASE;  /* start of slot area */
    uint32_t i;
    (void)ctx;
    if (offset > FLASH_APP_SIZE || len > FLASH_APP_SIZE - offset) {
        return -1;                       /* never read outside the slot area */
    }
    for (i = 0; i < len; i++) {
        buf[i] = base[offset + i];
    }
    return 0;
}
```

- **STM32**: internal flash is mapped at `0x0800_0000`. Plain reads work, and no HAL call is needed.
- **ESP32 (ESP-IDF)**: application partitions live in external SPI flash. Use `esp_partition_read()` (or `esp_flash_read()`) and turn its `esp_err_t` into 0 / -1. Because the flash is external, read the TOCTOU note in the threat model.
- **AVR (e.g. ATmega328P)**: flash is a separate address space, so read it with `pgm_read_byte_far()` / `pgm_read_byte()` from `<avr/pgmspace.h>`.

### 2.2 `min_version_read` / `min_version_write`: the anti-rollback counter

This value must be **impossible for software to lower**. Options, from best to weakest:

| Storage | How the counter works | Notes |
|---------|-----------------------|-------|
| Secure element (e.g. Microchip ATECC608) | Hardware monotonic counter | Also a good home for the key |
| **eFuses** (ESP32) | Burn one more bit per version ("thermometer code"): value = number of burned bits | ESP-IDF already has a `secure_version` eFuse field for its own anti-rollback, so reuse it rather than inventing a new field |
| **OTP area** (many STM32 parts have a small one-time-programmable block) | Thermometer code across OTP words; each version burns new bits, never erases | Limited number of bits, so only a few dozen "security versions" are possible |
| Write-protected flash page | Store the value, then lock the page | Only as strong as the lock; may be erasable by a debugger |
| EEPROM / normal flash | Plain value | **Not monotonic.** Software or an attacker can rewrite it. Acceptable for experiments only |

Because OTP and eFuse counters have very few bits, real products separate the *marketing* version from a small **security version** that only increases for security fixes. With FirmSeal you would put the security version into `fw_version`, or have the HAL map `fw_version` onto the available bits and refuse to write values it cannot represent (returning non-zero, which the bootloader reports as `FS_ERR_MIN_VERSION_WRITE`).

`min_version_write` is only ever called with a value **greater** than the one read, and only after the image has been authenticated. Afterwards the library reads the value back to confirm it.

### 2.3 `log`

Optional. On a board, send each line out of a UART, or set it to `NULL` in production builds. The log strings are a large part of `boot.o`. Removing them is an obvious size optimisation (not implemented yet).

## 3. Where the key should live

The key must be readable by the bootloader and by nothing else.

- **Best: inside a secure element** that computes HMAC itself (the ATECC608 supports HMAC-SHA256), so the key never enters MCU RAM. That needs a small change: replace the HMAC calls in `fs_boot_authenticate()` with "send header prefix and payload to the SE, get the tag back".
- **eFuse key block with read protection** (ESP32): hardware can use the key while software cannot read it back. Note that ESP32 also offers its own **Secure Boot V2 (RSA-PSS / ECDSA)**, which is the better choice for a shipping ESP32 product.
- **Read-protected internal flash** (STM32 RDP level 1/2, or a TrustZone secure region on STM32L5/U5/H5): put the key in the bootloader's own protected sector, set write protection on that sector, and disable the debug port in production (RDP level 2 is permanent).
- **AVR**: lock bits can stop external readout of flash, but there is no isolation between bootloader and application. Any code running on the chip can read the key, so treat AVR ports as demonstrations.

Whatever you choose, remember the core limitation: **with HMAC, the device key is also a signing key**. Use a different key per product line at the very least. For anything that ships, move to asymmetric signatures (roadmap: Ed25519), so the device only stores a public key.

## 4. Jumping to the application (not implemented, board-specific)

`fs_boot_select()` only decides. Starting the image is up to the port. On a Cortex-M (STM32) the usual sequence is:

1. Disable interrupts and stop peripherals the bootloader started (SysTick, UART, ...).
2. Point the vector table at the application: `SCB->VTOR = app_address;` (on Cortex-M0, which has no VTOR, use remapping).
3. Load the main stack pointer from the first word of the application's vector table: `__set_MSP(*(uint32_t *)app_address);`.
4. Branch to the reset handler stored in the second word.

**Execute-in-place and A/B:** firmware is linked to run at one fixed address, but slot A and slot B sit at different addresses. Real designs solve this in one of these ways:

- build each release twice (one binary linked for each slot);
- copy (or swap) the verified image into a fixed execution area before jumping, as MCUboot's "swap" and "overwrite" modes do (re-verify after copying);
- use position-independent code.

The payload starts 64 bytes after the slot start (after the header), so the link address and vector table alignment must account for that. On Cortex-M3/M4 the vector table must be aligned to a power of two of at least 128 bytes (often 512 bytes on STM32, depending on how many interrupts the part has). You may need to pad the start of the payload so the vector table lands on such a boundary.

## 5. Hardening checklist for a real device

- [ ] Bootloader sector write-protected (STM32 WRP, ESP32 flash encryption + secure boot, AVR BOOTLOCK bits).
- [ ] Debug port disabled or locked (RDP level 2, JTAG eFuse disable).
- [ ] Key in protected storage (section 3), never in the application image.
- [ ] Counter in monotonic storage (section 2.2).
- [ ] Image verified in the memory it executes from (or copied to internal memory first).
- [ ] Watchdog enabled during verification, so a hang reboots into recovery.
- [ ] Log strings stripped or the UART disabled in production builds.
- [ ] `FS_BOOT_CHUNK_SIZE` sized for your RAM (default 256 bytes; 64 is fine for tiny parts).

## 6. Rough resource budget

From `make size` / `make size-arm` (host x86-64 gcc and clang Cortex-M4 compile-only; see the README for the exact output): about **7 KB of code**, **132 bytes of `.bss`**, and roughly **1.2-1.5 KB of stack** on the deepest call chain plus your HAL. That fits comfortably on a Cortex-M3/M4 with tens of KB of RAM. An **ATmega328P (2 KB RAM)** would be very tight: you would need `-DFS_BOOT_CHUNK_SIZE=64`, no logging, and a measured stack. Nobody has done that yet.

## 7. What is left to do for a real port

1. Pick a board (e.g. an STM32 Nucleo-F4 or ESP32-DevKitC), write the four HAL functions and the jump code.
2. Decide the slot layout and the execute-in-place strategy (section 4).
3. Provision the key and lock the device (section 5).
4. Re-run the size and stack measurements with the real cross-compiler and linker map, and measure boot time for a typical image size.
5. Repeat the tamper, rollback and power-loss scenarios on the board (e.g. by cutting power during an update).
6. Replace HMAC with Ed25519 before considering it for real use.
