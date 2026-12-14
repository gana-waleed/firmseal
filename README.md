# FirmSeal

[![CI](https://github.com/gana-waleed/firmseal/actions/workflows/ci.yml/badge.svg)](https://github.com/gana-waleed/firmseal/actions/workflows/ci.yml) ![License: MIT](https://img.shields.io/badge/license-MIT-063a78) [![Portfolio](https://img.shields.io/badge/portfolio-gana--waleed.vercel.app-0c4486)](https://gana-waleed.vercel.app) [![More projects](https://img.shields.io/badge/more%20projects-%40gana--waleed-04305f)](https://github.com/gana-waleed)

**Secure boot and firmware-update verification for microcontrollers, written from scratch in portable C99. Images carry an HMAC-SHA256 tag, the device keeps an A/B slot pair with automatic fallback, and an anti-rollback counter blocks downgrades. No malloc, no dependencies.**

This is the embedded / firmware-security part of my portfolio, *cybersecurity + embedded systems: securing systems from the transistor to the browser*. It is purely defensive.

> Status: a working library, simulator and tool, **tested on a host (x86-64 Linux) flash simulator only**. It has not run on a real microcontroller yet. See [Limitations](#honest-limitations).

---

<!-- demo:start -->
<p align="center"><img src="docs/demo.svg" width="100%" alt="FirmSeal demo: One tampered byte: the bootloader refuses it and falls back. Animated replay of the real console output in examples/demo-output.txt."></p>
<!-- demo:end -->

## Why secure boot matters

A microcontroller runs whatever code sits in its flash. Without a check at boot:

- **Malicious or tampered updates run.** Someone who can reach the update channel (a compromised server, a man-in-the-middle, a USB/UART port, or a stolen laptop with the build output) can install their own firmware: a backdoor, a botnet client, or code that damages the hardware it controls.
- **Corrupted updates brick devices.** A power cut halfway through writing flash leaves a half-written image. If the device jumps into it, it crashes and may never come back.
- **Rollback reopens fixed holes.** Suppose v2 had a vulnerability and v3 fixed it. An attacker can re-install the *genuine, correctly signed* v2 and exploit the old bug. A signature alone cannot stop this, because v2's signature is valid.

FirmSeal deals with all three: every image must carry a valid tag over its header and payload, a second slot gives a known-good fallback, and a monotonic minimum version (kept in OTP / eFuse style storage) refuses anything older than what the device already ran.

## Features

- **Crypto from scratch** (`src/crypto/`): SHA-256 (FIPS 180-4) and HMAC-SHA256 (RFC 2104) with streaming `init/update/final` APIs, constant-time tag comparison, and secure wiping of key material. Checked against NIST / FIPS example vectors and all 7 RFC 4231 HMAC test cases.
- **Strict image format** (`src/image.c`): a 64-byte header, serialised byte by byte in little-endian order, so it never depends on CPU endianness or C struct padding. The parser and verifier reject bad magic, unknown header versions, non-zero reserved bytes, unknown flags, sizes that don't fit the slot (with overflow-safe checks), truncated images and trailing data.
- **Bootloader library** (`src/boot.c`): reaches hardware only through a small HAL struct of function pointers. It streams the payload through HMAC in **256-byte chunks**, so RAM use does not grow with image size. It handles A/B selection (highest valid version wins, falls back to the other slot, otherwise recovery), raises the anti-rollback minimum only **after** an image has been authenticated, fails closed if flash or the rollback counter cannot be read, and has clear status enums with string names.
- **Host tool** `firmseal`: `keygen` (from `/dev/urandom`, mode 0600, never overwrites), `sign`, `verify`, `inspect`.
- **Flash simulator demo** (`sim/`): five scripted attack and fault scenarios that run the real bootloader code against simulated NOR flash and a one-way OTP counter.
- **Tests**: 42 unit tests (988 checks), including an **exhaustive single-bit tamper test** (all 5,312 bit flips of a signed image are rejected by both verifiers), plus 30 end-to-end CLI tests. All of them also pass under AddressSanitizer + UBSan.
- **Embedded discipline**: the device code uses only `<stdint.h>`/`<stddef.h>` (it compiles `-ffreestanding` for Cortex-M4 with no C library), never calls `malloc`, has no recursion, and its stack use is measured with `-fstack-usage`.

## Demo

`make demo` runs five scenarios: (1) a valid image boots, (2) one tampered byte, (3) a rollback to an old but correctly signed image, (4) the wrong key, (5) both slots bad. Here is a real excerpt (scenario 2). The `|` lines are the bootloader's own log:

```text
[2] One byte of slot A tampered
    why   : a modified update (malware patch, bit rot) must not run
    setup : slot A <- v2, 4600-byte payload, signed with device key
    setup : slot B <- v1, 4300-byte payload, signed with device key
    attack: slot A byte at offset 0x0512 changed 0xb4 -> 0xee
    setup : anti-rollback minimum = 1
    | anti-rollback counter: minimum allowed version = 1
    | slot A: header OK, version 2, payload 4600 bytes
    | slot B: header OK, version 1, payload 4300 bytes
    | slot A: verifying HMAC-SHA256 over 32 header + 4600 payload bytes, 256-byte chunks
    | slot A: REJECTED at authentication: FS_ERR_AUTH_FAILED (HMAC tag mismatch: tampered image or wrong key)
    | falling back to slot B
    | slot B: verifying HMAC-SHA256 over 32 header + 4300 payload bytes, 256-byte chunks
    | slot B: tag OK - image is authentic
    | decision: BOOT_SLOT_B (version 1)
    | anti-rollback: minimum version unchanged at 1
    result: BOOT_SLOT_B (v1), minimum 1 -> 1  [37 flash reads, largest 256 bytes]
    expect: BOOT_SLOT_B, minimum 1  ->  AS EXPECTED
...
Summary: 5/5 scenarios behaved as expected.
```

The full output is in [`examples/demo-output.txt`](examples/demo-output.txt). Scenario 3 is the interesting one: the attacker plants a genuinely signed old v2 *and* corrupts v3, hoping the fallback logic will "helpfully" boot v2. The anti-rollback check refuses, and the device goes to recovery instead of running vulnerable code.

## Architecture

```text
 HOST (build machine)                     DEVICE (microcontroller)
 --------------------                     -------------------------------------
  app.bin                                  flash
     |                                     +-----------------+-----------------+
     v                                     |  slot A         |  slot B         |
  firmseal sign --key K --version N        |  [hdr|payload]  |  [hdr|payload]  |
     |                                     +--------+--------+--------+--------+
     v                                              |  fs_hal_t.flash_read()
  app.img  ---- update channel ---->  (written to   v
                                       inactive  +-------------------------------+
                                       slot)     | src/boot.c  fs_boot_select()  |
                                                 |  1. read min version  (OTP)   |
  OTP / eFuse:  min_version  <-------------------|  2. parse both headers        |-- src/image.c
                (only goes up)    5. raise it    |  3. HMAC-stream best slot     |-- src/crypto/
                                                 |  4. fall back, or RECOVERY    |   sha256, hmac,
                                                 +---------------+---------------+   ct (const-time)
                                                                 |
                                                   jump to payload  |  stay in recovery
```

Module dependencies (arrows point to what a module uses):

```text
 tools/firmseal.c   sim/demo.c + sim/flash_sim.c   tests/*.c        <- host only
         \                  |                       /
          v                 v                      v
        src/boot.c    A/B selection + anti-rollback, talks to HW via fs_hal_t
        src/image.c   header encode / strict parse / tag helpers
        src/status.c  fs_status_t names and descriptions
        src/crypto/   sha256.c, hmac_sha256.c, ct.c                <- device code
```

## Image format

All integers are little-endian. Every field is written and read one byte at a time; no C struct is ever cast onto the bytes.

| Offset | Size | Field            | Rules                                                                 |
|-------:|-----:|------------------|-----------------------------------------------------------------------|
| 0      | 4    | `magic`          | ASCII `FSEL`. Erased flash (`FF FF FF FF`) fails here                 |
| 4      | 4    | `header_version` | must be `1`                                                           |
| 8      | 4    | `fw_version`     | monotonic firmware version, compared with the anti-rollback minimum   |
| 12     | 4    | `payload_size`   | must be `<= slot_size - 64` (checked without overflow)                |
| 16     | 4    | `flags`          | no flags are defined yet, so any set bit is rejected ("must understand") |
| 20     | 12   | `reserved`       | must be zero                                                          |
| 32     | 32   | `tag`            | `HMAC-SHA256(key, bytes[0..31] ‖ payload)`                            |
| 64     | n    | payload          | the firmware                                                          |

The tag sits at the end of the header, so "header without tag" is just its first 32 bytes, and every other header field (version, size, flags) is authenticated.

## Build, run, test

Requirements: a C99 compiler (`gcc` by default), `make`, and a POSIX shell with the usual Unix tools (`dd`, `head`, `cmp`, used by the CLI tests). No libraries.

```sh
git clone https://github.com/gana-waleed/firmseal
cd firmseal
make            # builds build/firmseal, build/fs_demo, build/fs_tests
make test       # unit tests + CLI tests
make asan       # same, built with -fsanitize=address,undefined
make demo       # the five secure-boot scenarios
make size       # device-side footprint at -Os
make size-arm   # optional: Cortex-M4 objects via clang (compile only)
make clean
```

Everything compiles with `gcc -std=c99 -O2 -Wall -Wextra -Wpedantic -Werror`, and the suite also builds and passes with `make CC=clang` (clang 18).

Using the tool:

```sh
./build/firmseal keygen device.key                      # 256-bit key, mode 0600
./build/firmseal sign --key device.key --version 3 app.bin app.img
./build/firmseal verify --key device.key app.img        # exit 0 = authentic, 1 = rejected
./build/firmseal inspect app.img                        # header fields, no key needed
```

### Test results (real run)

```text
42 tests, 988 checks, 0 failed checks, 0 failed tests
ALL TESTS PASSED
...
CLI tests: 30 passed, 0 failed
```

What is covered: SHA-256 vectors (NIST/FIPS examples including one million `a`), streaming equivalence for every length 0..300, RFC 4231 HMAC cases 1-7, constant-time compare, byte-exact little-endian layout, sign/verify round trip, empty payload, wrong key, truncation (0, 1, 63, 64 bytes and 1 byte short), trailing data, oversized and wrap-around sizes (`0xFFFFFFC0`, `0xFFFFFFFF`, ...), bad magic, bad header versions, non-zero reserved bytes, all 32 unknown flag bits, rollback rejection, version equal to the minimum, A/B selection and tie-break, fallback after tamper and after header corruption, a fallback-as-downgrade attack, recovery, the minimum raised **only after** the whole payload was read and authenticated (checked by counting HAL calls), HAL read/write failures, invalid configurations, and chunked streaming (no flash read larger than 256 bytes).

The exhaustive tamper test flips each of the 5,312 bits of a 664-byte signed image (header, tag and a payload that spans three chunks) one at a time and runs both the host verifier and the device's streaming verifier on each one:

```text
bit flips tested: 5312 (every bit of a 664-byte image)
accepted: buffer verifier 0, bootloader 0
caught by (boot)  : FS_ERR_BAD_MAGIC=32 FS_ERR_BAD_HEADER_VERSION=32 FS_ERR_BAD_RESERVED=96
                    FS_ERR_UNKNOWN_FLAGS=32 FS_ERR_SIZE_TOO_LARGE=18 FS_ERR_AUTH_FAILED=5102
```

## Footprint (real measurements)

> **These are approximations, not hardware measurements.** No `arm-none-eabi-gcc` is installed on the machine used (`which arm-none-eabi-gcc` finds nothing), so `make size` uses the **host compiler on x86-64**. `make size-arm` adds a second data point from **clang 18 targeting Cortex-M4 (Thumb-2)**. Those objects were compiled only: never linked, never run on a board. If `arm-none-eabi-gcc` is installed, `make size` switches to it automatically.

`make size`: device code only (crypto + image + status + boot, no host tool), `gcc -Os` on x86-64, with stack protector, unwind tables and the x86-64 red zone turned off because a bare-metal build has none of them:

```text
   text	   data	    bss	    dec	    hex	filename
   2961	      0	    132	   3093	    c15	build/size/boot.o
     91	      0	      0	     91	     5b	build/size/ct.o
    434	      0	      0	    434	    1b2	build/size/hmac_sha256.o
    889	      0	      0	    889	    379	build/size/image.o
   1241	      0	      0	   1241	    4d9	build/size/sha256.o
   1301	      0	      0	   1301	    515	build/size/status.o
   6917	      0	    132	   7049	   1b89	(TOTALS)
```

`make size-arm` (clang `--target=arm-none-eabi -mcpu=cortex-m4 -mthumb -Os`, compile only):

```text
   text	   data	    bss	    dec	    hex	filename
   3788	      0	    132	   3920	    f50	build/size-arm/boot.o
     80	      0	      0	     80	     50	build/size-arm/ct.o
    318	      0	      0	    318	    13e	build/size-arm/hmac_sha256.o
    824	      0	      0	    824	    338	build/size-arm/image.o
   1202	      0	      0	   1202	    4b2	build/size-arm/sha256.o
   1023	      0	      0	   1023	    3ff	build/size-arm/status.o
   7235	      0	    132	   7367	   1cc7	(TOTALS)
```

How to read these numbers:

- **About 7 KB of flash, 0 bytes of initialised data, 132 bytes of `.bss`** (the static 128-byte log-line buffer and its length).
- `text` includes read-only data: the log and status strings, and the SHA-256 constants. In the ARM build it also includes 248 bytes of `.ARM.exidx` unwind entries (8 per function) that clang emits.
- `image.o` also contains host-side helpers (`fs_image_sign`, `fs_image_compute_tag`, `fs_image_verify_buffer`, `fs_image_encode_header`): 632 of its 889 bytes on x86-64. A real firmware link with `--gc-sections` would drop them, because the bootloader never calls them.
- Most of `boot.o` and all of `status.o` is human-readable logging. A production build could strip it.

**RAM / stack.** The streaming buffer is **256 bytes** (`FS_BOOT_CHUNK_SIZE`, a stack array in `fs_boot_authenticate`; override with `-DFS_BOOT_CHUNK_SIZE=64`). The largest frames reported by `-fstack-usage` are:

| Function               | x86-64 gcc -Os | Cortex-M4 clang -Os |
|------------------------|---------------:|--------------------:|
| `fs_boot_authenticate` | 592 B          | 568 B               |
| `fs_boot_select`       | 288 B          | 280 B               |
| `fs_sha256_compress`   | 176 B          | 164 B               |
| `fs_hmac_sha256_init`  | 160 B          | 152 B               |

I added up the frames along the deepest call chain by hand: `fs_boot_select -> fs_boot_try_slot -> fs_boot_authenticate -> fs_hmac_sha256_init -> fs_sha256_update -> fs_sha256_compress`. That gives **1,336 B (x86-64) / 1,236 B (Cortex-M4)**, plus whatever the board's HAL callbacks use. A static analyser would also count the `fs_sha256()` call inside `fs_hmac_sha256_init`, which only runs for keys longer than 64 bytes (never with FirmSeal's 32-byte key). Counting it gives 1,480 B / 1,372 B.

## Design decisions

- **Why streaming verification?** An MCU might have 20 KB of RAM and a 200 KB image. HMAC is computed incrementally, so the bootloader reads 256 bytes, feeds them to `update()`, and reuses the buffer. RAM use is constant whatever the image size, and the test suite checks that no flash read is ever larger than one chunk.
- **Why a constant-time compare?** `memcmp` returns at the first differing byte. If an attacker can time the check (by measuring boot time, or with a logic analyser on a debug pin), they learn how many leading tag bytes were right and can forge a tag one byte at a time: about 32 × 256 guesses instead of 2^256. `fs_ct_equal` always touches every byte and has no data-dependent branch.
- **Why HMAC and not a plain hash?** A hash only detects accidental corruption, because anyone can recompute it for a modified image. HMAC needs the key. It is also immune to SHA-256's length-extension property, which breaks the naive `SHA256(key ‖ data)`.
- **Why A/B slots?** An update is written to the *inactive* slot while the current firmware stays untouched. If the new image is corrupt (power loss, bad download, tampering), the bootloader falls back to the other slot instead of bricking the device. Recovery mode is the last resort when both are bad.
- **Why raise the minimum version only after success?** The `fw_version` field means nothing until the tag has verified. If the counter were raised from an unauthenticated header, an attacker could write a fake header claiming version `0xFFFFFFFF` and permanently brick every future genuine update. So: authenticate first, then raise the counter, then read it back to confirm the write.
- **Why check the rollback rule before the MAC?** An image below the minimum is refused whether or not it is authentic, so there is no reason to spend time authenticating it. An unauthenticated version number can only cause a *rejection* at that point, never an acceptance.
- **Why "highest claimed version first"?** It means only one slot is authenticated in the normal case, which keeps boot time down. Claimed versions are untrusted, but they only decide the *order* of checks. An attacker-signed "v9" in scenario 4 wins the ordering, fails authentication, and does not move the counter.
- **Why authenticate the exact header bytes that were parsed?** The raw header is kept in RAM and fed to the MAC, so the bytes the decisions were based on are the bytes that get verified, never a second read that could differ.
- **Why strict, fail-closed parsing?** Unknown header versions, flags and non-zero reserved bytes are rejected rather than ignored. If a future version adds an "encrypted payload" flag, an old bootloader must refuse that image, not jump into ciphertext. Any HAL error (unreadable flash, unreadable rollback counter) also means "do not boot".
- **Why explicit little-endian serialisation?** Struct layout, padding and byte order are implementation-defined. Reading bytes and shifting (after casting to `uint32_t`, which avoids signed-overflow UB) gives the same result on every compiler and CPU.
- **Why a HAL of function pointers?** The same `boot.c` runs against the simulator in tests and against real flash drivers on a board. Porting means writing four small functions ([`docs/PORTING.md`](docs/PORTING.md)).
- **Why a static log buffer?** It keeps 128 bytes off the deepest stack path. The bootloader is single-threaded, so this is safe. The trade-off is that the boot functions are not reentrant, and that is documented.

## Honest limitations

- **Symmetric key on the device.** HMAC means the device holds the *same secret* that signs firmware. If it is ever extracted (debug port left open, flash readout, a side-channel attack), the attacker can sign firmware that every device sharing that key will accept. **Production secure boot uses asymmetric signatures (Ed25519 / ECDSA P-256)**, so the device only stores a *public* key, and extracting it gives an attacker nothing. Per-device keys would limit the damage but complicate signing. Ed25519 is the top roadmap item.
- **No protection against physical attacks.** Fault injection (voltage or clock glitching to skip the comparison branch), power and EM side-channel analysis of the HMAC, and flash readout are all out of scope. Hardened bootloaders use redundant checks, glitch-resistant control flow and hardware crypto.
- **Host-tested only.** Everything has been tested on the x86-64 simulator. The code has not run on an STM32, ESP32, AVR or any other board, and the footprint numbers above are compiler output, not on-target measurements.
- **The root of trust is assumed, not built.** The bootloader itself must be immutable (ROM or write-protected flash), and the key and counter must sit in protected storage. FirmSeal provides the verification logic, not that hardware setup.
- **No confidentiality.** Images are authenticated, not encrypted. Anyone who intercepts an update or dumps flash can read the firmware.
- **Time-of-check / time-of-use.** If the image is executed in place from *external* flash, an attacker with access to the bus could swap bytes after verification. Copy to internal memory first, then verify the copy (see the threat model).
- **The counter rises on the first boot.** A genuine but buggy update cannot be rolled back to the previous version after its first boot. MCUboot-style "trial boot, then the application confirms" would be safer.
- **Not independently reviewed.** The crypto passes official test vectors, but it has not been audited. Use a vetted library (e.g. Mbed TLS, wolfSSL, Monocypher) for anything that ships.

## Roadmap

1. **Ed25519 signatures**, so the device stores only a public key (replacing HMAC).
2. **Encrypted images** (e.g. AES-CTR + MAC, or AES-GCM) for firmware confidentiality.
3. **Hardware port on a real board** (STM32 Nucleo or ESP32), with real flash drivers, a real jump-to-application and on-target size and stack measurements.
4. **Measured boot**: extend a hash of each stage into a register or log that can be remotely attested.
5. Trial boot with application confirmation before the rollback counter is raised.

## Project layout

```text
firmseal/
├── Makefile                 all, test, asan, demo, size, size-arm, clean
├── src/                     device-side code (portable C99, freestanding)
│   ├── crypto/              sha256.[ch], hmac_sha256.[ch], ct.[ch]
│   ├── image.[ch]           image format: encode, strict parse, tag helpers
│   ├── boot.[ch]            A/B selection, streaming verification, anti-rollback
│   └── status.[ch]          result codes and their names
├── tools/firmseal.c         host CLI: keygen, sign, verify, inspect
├── sim/                     flash + OTP simulator (flash_sim.[ch]) and demo.c
├── tests/                   minimal harness, unit tests, tamper test, cli_test.sh
├── docs/                    HOW-IT-WORKS.md, THREAT-MODEL.md, PORTING.md
└── examples/demo-output.txt real output of `make demo`
```

## Further reading in this repo

- [`docs/HOW-IT-WORKS.md`](docs/HOW-IT-WORKS.md): learning guide covering the chain of trust, SHA-256 internals step by step, HMAC, timing attacks, A/B + rollback, a file-by-file code walk-through and interview questions.
- [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md): assets, adversaries, entry points, what is and isn't protected.
- [`docs/PORTING.md`](docs/PORTING.md): implementing the HAL on STM32 / ESP32 / AVR, and where the key and counter should live.

## Author

**Gana Waleed**, Software Engineering student, Egyptian Chinese University (class of 2027).

## License

MIT. See [`LICENSE`](LICENSE).
