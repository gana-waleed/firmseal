# How FirmSeal works: a learning guide

This guide explains every idea FirmSeal relies on, from the chain of trust down to the individual rounds of SHA-256, and then walks through the code file by file. It ends with interview questions and answers.

Contents:

1. [The chain of trust](#1-the-chain-of-trust)
2. [SHA-256, step by step](#2-sha-256-step-by-step)
3. [HMAC, and why a plain hash is not enough](#3-hmac-and-why-a-plain-hash-is-not-enough)
4. [Timing attacks and constant-time comparison](#4-timing-attacks-and-constant-time-comparison)
5. [The image format and strict parsing](#5-the-image-format-and-strict-parsing)
6. [A/B slots and anti-rollback](#6-ab-slots-and-anti-rollback)
7. [Code walk-through, file by file](#7-code-walk-through-file-by-file)
8. [How it is tested](#8-how-it-is-tested)
9. [Ten likely interview questions](#9-ten-likely-interview-questions)

---

## 1. The chain of trust

A CPU executes whatever is at its reset vector. Secure boot makes sure that each piece of code checks the next one **before** handing over control:

```text
 [ROM / locked bootloader]  --verifies-->  [application firmware]  --(could verify)-->  [next stage...]
   trusted because it                        trusted only after
   cannot be modified                        its tag checks out
```

The first link, the **root of trust**, cannot be verified by anything earlier, so it has to be trusted because it is immutable: mask ROM, or flash that hardware write protection makes read-only. Everything else is trusted only because something already trusted checked it.

FirmSeal is the logic for the second link. It sits in the immutable bootloader, and before jumping to the application it answers three questions:

1. **Is this image authentic?** Was it produced by someone holding the key, and is it unmodified? (HMAC tag)
2. **Is it fresh enough?** Is it at least as new as the newest version this device has already run? (anti-rollback)
3. **If not, what now?** Try the other slot, otherwise stay in recovery mode. (A/B fallback)

The chain is only as strong as its root: if the bootloader or the key storage can be rewritten, all of this can be bypassed. That is why the threat model lists those as assumptions.

## 2. SHA-256, step by step

SHA-256 (FIPS 180-4) turns any message into a 32-byte digest. Changing one input bit changes about half the output bits, and nobody knows how to find two messages with the same digest. FirmSeal uses it inside HMAC.

### 2.1 Padding: make the length a multiple of 64 bytes

SHA-256 processes 64-byte (512-bit) blocks. The message is padded:

1. append one `1` bit (the byte `0x80`);
2. append `0` bits until the length is 56 mod 64 bytes;
3. append the original length **in bits** as a 64-bit big-endian number.

Example, `"abc"` (3 bytes = 24 bits) becomes exactly one block:

```text
61 62 63 80 00 00 00 00  00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 18   <- 24 = 0x18 bits
```

If the message leaves fewer than 8 free bytes in its last block (56 bytes or more in that block), the padding spills into an extra block. The 56-byte NIST test vector exists to test exactly that edge case. In the code this is `fs_sha256_final()`.

### 2.2 The state and the constants

- The state is eight 32-bit words **H0..H7**. They start as the first 32 bits of the fractional parts of the square roots of the first 8 primes (for example, sqrt(2) = 1.41421356..., and 0.41421356... × 2^32 = `0x6a09e667`).
- 64 round constants **K0..K63** come from the cube roots of the first 64 primes.

These are "nothing up my sleeve" numbers: anyone can recompute them, so the designers could not have hidden a weakness in them.

### 2.3 Six bit functions

All are on 32-bit words. `ROTR` means rotate right, `>>` means shift right.

| Function | Definition | Intuition |
|----------|------------|-----------|
| `Ch(x,y,z)`  | `(x & y) ^ (~x & z)` | for each bit, x *chooses* y or z |
| `Maj(x,y,z)` | `(x & y) ^ (x & z) ^ (y & z)` | bitwise majority vote |
| `Σ0(x)` | `ROTR2 ^ ROTR13 ^ ROTR22` | mixes `a` each round |
| `Σ1(x)` | `ROTR6 ^ ROTR11 ^ ROTR25` | mixes `e` each round |
| `σ0(x)` | `ROTR7 ^ ROTR18 ^ SHR3` | expands the message schedule |
| `σ1(x)` | `ROTR17 ^ ROTR19 ^ SHR10` | expands the message schedule |

### 2.4 Processing one block (the compression function)

1. **Message schedule.** Split the block into 16 big-endian words W0..W15. Extend to 64 words with `W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]`.
2. **Load working variables** `a..h` from `H0..H7`.
3. **64 rounds.** Each round computes
   `T1 = h + Σ1(e) + Ch(e,f,g) + K[t] + W[t]` and
   `T2 = Σ0(a) + Maj(a,b,c)`, then shifts the variables down:
   `h=g, g=f, f=e, e=d+T1, d=c, c=b, b=a, a=T1+T2`.
4. **Feed-forward.** Add `a..h` back into `H0..H7`. Without this step the rounds could be run backwards; with it, the compression function becomes one-way.

All additions are modulo 2^32, which in C is simply `uint32_t` wrap-around (well defined for unsigned types).

**Embedded optimisation in FirmSeal:** the spec writes W as a 64-word array (256 bytes), but `W[t]` only ever needs the last 16 words. `fs_sha256_schedule()` keeps a **16-word ring buffer** indexed with `t & 15`: when round `t` runs, `w[t & 15]` still holds `W[t-16]`, and it is then overwritten with `W[t]`. That saves 192 bytes of stack.

### 2.5 Output

After the last block, write `H0..H7` out big-endian: 32 bytes.

### 2.6 Streaming

`fs_sha256_update()` copies input into a 64-byte buffer and compresses each time the buffer fills. Hashing `"ab"` then `"c"` is identical to hashing `"abc"`, and the tests check that for every length from 0 to 300. That is what lets the bootloader hash a large image 256 bytes at a time.

### 2.7 The structural weakness HMAC fixes

SHA-256 is a **Merkle-Damgard** hash: the digest *is* the internal state after the last block. Section 3 explains why that matters.

## 3. HMAC, and why a plain hash is not enough

### 3.1 A hash alone is not authentication

If the image just carried `SHA256(image)`, an attacker would modify the image and recompute the hash. A hash detects *accidents*, not *attackers*. Authentication needs a secret: a **message authentication code** (MAC).

### 3.2 Why not `SHA256(key ‖ message)`?

Because of the Merkle-Damgard structure. Given `SHA256(key ‖ m)`, an attacker can load that digest back in as the internal state and keep hashing. That produces a valid `SHA256(key ‖ m ‖ padding ‖ extra)` for a longer message, **without knowing the key**. This is the **length-extension attack**.

### 3.3 The HMAC construction (RFC 2104)

```text
K0     = key padded with zeros to 64 bytes   (keys longer than 64 bytes are hashed first)
inner  = SHA256( (K0 XOR 0x36...36) ‖ message )
tag    = SHA256( (K0 XOR 0x5c...5c) ‖ inner )
```

The outer hash, keyed again, hides the inner hash's state, so length extension no longer works, and HMAC has a security proof based on properties of the compression function. The two pads (`ipad = 0x36`, `opad = 0x5c`) make the inner and outer keys different.

In `src/crypto/hmac_sha256.c`, `init()` absorbs the `ipad` block into the inner context and the `opad` block into the outer context straight away. Then the raw key can be wiped and does not have to stay in RAM until `final()`.

FirmSeal's tag is `HMAC-SHA256(key, header[0..31] ‖ payload)`, with a 32-byte random key.

## 4. Timing attacks and constant-time comparison

### 4.1 The attack

The obvious comparison:

```c
if (memcmp(computed, stored, 32) == 0) boot();
```

`memcmp` stops at the first difference. A forged tag whose first byte is right takes slightly longer to reject than one whose first byte is wrong. An attacker who can measure that time (boot time over many tries, or a debug pin on a logic analyser) can:

1. try all 256 values of byte 0 and keep the slowest;
2. move on to byte 1, and so on.

That takes about 32 × 256 = 8,192 guesses (times a few repeats to average out noise) instead of 2^256. The secret leaks one byte at a time.

### 4.2 The fix (`src/crypto/ct.c`)

```c
uint8_t diff = 0;
for (i = 0; i < len; i++)
    diff |= a[i] ^ b[i];                         /* touch every byte, always */
return (int)((((uint32_t)diff - 1u) >> 8) & 1u); /* 1 if diff == 0, no branch */
```

The loop always runs `len` times, and the final step turns "diff is zero" into 0 or 1 arithmetically, without branching on the secret.

Caveats worth knowing:

- In theory a compiler could rewrite the loop to exit early. In practice they don't for this pattern, but high-assurance code checks the generated assembly.
- Constant time also means **no secret-dependent table lookups** (cache timing). SHA-256 has none, unlike table-based AES.
- FirmSeal also **wipes the computed tag**. When verification fails, that buffer holds the *correct* tag for the attacker's image, and leaking it later would hand them a forgery.

## 5. The image format and strict parsing

```text
 0      4     8          12           16     20         32             64
 +------+-----+----------+------------+------+----------+--------------+---------....
 | FSEL | hv  | fw_ver   | payload_sz | flags| reserved | tag (32)     | payload
 +------+-----+----------+------------+------+----------+--------------+---------....
 <------------- authenticated header bytes 0..31 ------> <- not MAC'd -> <- MAC'd ->
```

Rules the parser (`fs_image_parse_header`) enforces, in order:

1. **Magic** must be `FSEL`. Erased NOR flash reads `FF FF FF FF` and fails here.
2. **Header version** must be 1. Never guess at a format you don't know.
3. **Reserved bytes** must be zero, so future versions can use them safely.
4. **Flags**: any unknown bit is rejected ("must understand"). An old bootloader must refuse an image with a future "encrypted" flag rather than execute ciphertext.
5. **Size**: `payload_size <= max_payload`, where `max_payload = slot_size - 64` comes from trusted configuration. Writing it as `64 + payload_size <= slot_size` would be a bug: with `payload_size = 0xFFFFFFC0`, the sum wraps around to 0 in 32 bits and passes.

Two portability rules:

- **No struct casting.** `*(struct header *)buf` depends on padding, alignment (an unaligned 32-bit load can fault on Cortex-M0) and endianness. FirmSeal reads each field with `fs_load_le32()`, byte by byte.
- **Cast before shifting.** `p[3] << 24` promotes `p[3]` to `int`. If the byte is 0x80 or above, that overflows a signed int (undefined behaviour), and on 16-bit-int AVR the result is simply wrong. `(uint32_t)p[3] << 24` is correct everywhere.

## 6. A/B slots and anti-rollback

### 6.1 Why two slots

Updates are written to the **inactive** slot while the running firmware stays intact. If the new image is broken (power cut, bad download, tampering), there is still a good image to boot.

### 6.2 The decision algorithm (`fs_boot_select`)

```text
read min_version from OTP --fail--> RECOVERY (fail closed)
for each slot: read 64-byte header, parse, and reject if version < min_version
first  = acceptable slot with the highest claimed version (tie: preferred slot)
second = the other slot
for slot in (first, second):
    if header was acceptable and HMAC(stream payload) == tag:
        boot it; if version > min_version: write min_version = version, read back
        return
RECOVERY
```

Why this order?

- **Headers first (cheap), MAC second (expensive).** Most bad slots (erased, foreign data, too old) are rejected after 64 bytes.
- **Rollback check before the MAC.** An image below the minimum is refused whether or not it is authentic. The version is unauthenticated at that point, but it can only cause a *rejection*.
- **Highest claimed version first.** In the normal case only one slot is authenticated. Claimed versions only set the order; nothing boots without a valid tag.
- **The counter rises only after authentication.** Otherwise an attacker could write a fake header saying `0xFFFFFFFF`, push the counter to the maximum, and make every genuine image "too old" forever: a permanent brick.
- **Read back after writing.** OTP writes can fail silently; never assume.
- **If the write fails, still boot.** The image is authentic and not too old, so running it is safe. Only future rollback protection is weaker until a later boot succeeds in raising the counter.

### 6.3 The subtle attack: fallback as a downgrade

The attacker plants a genuine old v2 in slot A *and* corrupts v3 in slot B. A naive "fall back to whatever verifies" bootloader would boot v2. FirmSeal applies the rollback rule to **every** slot, so the fallback is refused too, and the device goes to recovery. That is demo scenario 3 and `test_fallback_is_not_a_downgrade_path`.

### 6.4 Known trade-off

The counter is raised the first time a new version boots. If that version is genuine but buggy, the device can no longer fall back to the previous one. Production bootloaders (e.g. MCUboot) do a *trial boot*: the new image runs once, and the application must confirm it is healthy before the update becomes permanent.

## 7. Code walk-through, file by file

| File | What to look at |
|------|-----------------|
| `src/crypto/sha256.h/.c` | The streaming context (`state`, `total_len`, `block`, `block_len`). The six bit functions are small `static` functions (the compiler inlines them). `fs_sha256_schedule()` is the 16-word ring buffer. `fs_sha256_final()` does padding, including the extra-block case. Note `fs_secure_zero()` at the end of `final()`. |
| `src/crypto/hmac_sha256.h/.c` | Inner and outer contexts. Keys longer than 64 bytes are hashed first. The `ipad`/`opad` blocks are absorbed in `init()` so the key can be wiped right away. |
| `src/crypto/ct.h/.c` | `fs_ct_equal()` (section 4) and `fs_secure_zero()`, which writes through a `volatile` pointer so the compiler cannot delete the "useless" stores to a buffer that is never read again. |
| `src/status.h/.c` | One enum for every failure reason. The name and description functions are `switch` statements without `default`, so `-Wall -Werror` breaks the build if someone adds a code and forgets its name. |
| `src/image.h/.c` | Layout constants and field offsets. `fs_load_le32` / `fs_store_le32`. `fs_image_parse_header()` (strict, ordered checks; `*out` untouched on error). `fs_image_decode_header()` (no validation, for display only). Host-side helpers `fs_image_sign()` and `fs_image_verify_buffer()` (exact length: rejects truncated *and* trailing data). |
| `src/boot.h/.c` | `fs_hal_t` (four function pointers), `fs_boot_config_t`, `fs_boot_decision_t`. In `boot.c`: a printf-free log formatter with a static buffer; `fs_boot_config_ok()` (rejects overlapping or out-of-range slots so later arithmetic cannot wrap); `fs_boot_check_header()` (keeps the **raw** header bytes so the MAC covers exactly what was parsed); `fs_boot_authenticate()` (256-byte chunk loop, constant-time compare, wipes); `fs_boot_first_choice()`; `fs_boot_accept()` (counter update + read-back); `fs_boot_select()` (the three phases). |
| `tools/firmseal.c` | Host CLI. `keygen` uses `open(O_CREAT \| O_EXCL, 0600)`: never overwrite a key, never make it world-readable. `fs_parse_u32()` rejects `-1`, `12abc` and values over 2^32-1, which `strtoul` alone would accept. Key files must be exactly 64 hex characters. `inspect` says clearly that it does **not** verify the tag. |
| `sim/flash_sim.h/.c` | A RAM array that behaves like NOR flash (erased = `0xFF`). The simulated OTP counter refuses to go down. Statistics (read count, largest read, reads before the counter write) let the tests prove streaming and ordering. Fault switches simulate HAL failures. |
| `sim/demo.c` | Five scenarios that run the real `fs_boot_select()` and compare the outcome with the expected one. Fixed public demo keys keep the output reproducible. |
| `tests/` | `harness.c` is about 130 lines of `FS_CHECK` / `FS_RUN_TEST`. Then crypto vectors, image parsing, boot decisions, the exhaustive tamper test, and `cli_test.sh` for the tool. |

## 8. How it is tested

- **Known-answer tests:** NIST/FIPS SHA-256 examples (`""`, `"abc"`, the 448- and 896-bit messages, one million `a`), RFC 4231 HMAC cases 1-7.
- **Equivalence tests:** streaming in pieces equals one-shot hashing for every length 0..300 (covers all padding edge cases).
- **Negative tests:** every parser rule has a test that breaks exactly that rule. Where the test edits a header field, it **re-signs** the image, so the parser rule rather than the MAC is what rejects it.
- **Exhaustive tamper test:** each of the 5,312 bits of a 664-byte signed image is flipped in turn. Both the host verifier and the device's streaming verifier must reject every flip, and they do. Afterwards the original must still verify, which proves the rejections came from the flips.
- **Behavioural tests on the simulator:** A/B choice, tie-break, fallback, recovery, rollback, counter written once and only after the last payload chunk was read, HAL failures, invalid configuration, no read larger than 256 bytes.
- **CLI tests:** `tests/cli_test.sh` runs the real binary: key permissions, no overwrite, round trip, tampering, truncation, argument validation.
- **Sanitizers:** `make asan` reruns everything with AddressSanitizer + UndefinedBehaviorSanitizer, set to abort on the first finding.

## 9. Ten likely interview questions

**1. Walk me through what happens at power-on.**
The immutable bootloader calls `fs_boot_select()`. It reads the minimum allowed version from OTP, and if it can't, it boots nothing. It reads both 64-byte headers and rejects bad magic, unknown versions or flags, non-zero reserved bytes, oversized payloads, and images older than the minimum. It then takes the remaining slot with the highest version and streams the header prefix and payload through HMAC-SHA256 in 256-byte chunks. If the tag matches (constant-time compare), it raises the minimum to that version, reads it back, and jumps to the payload. If not, it tries the other slot, and if that also fails it stays in recovery mode.

**2. Why HMAC instead of just a SHA-256 hash?**
A hash has no secret: an attacker who changes the image just recomputes it. A MAC needs the key. And not `SHA256(key ‖ m)`, because SHA-256's Merkle-Damgard structure allows length extension: from the digest you can compute a valid digest of `m ‖ padding ‖ extra` without the key. HMAC's nested, twice-keyed construction prevents that.

**3. What is the biggest weakness of your design, and how would you fix it?**
The device holds a symmetric key, so the verification key is also the signing key. If someone extracts it from one device, they can sign firmware for every device using that key. The fix is asymmetric signatures, Ed25519 or ECDSA: the private key stays in an HSM or offline signer, and the device only stores a public key, which is useless for signing. Second, there is no defence against fault injection: a glitch could skip the comparison. Hardened bootloaders duplicate checks and use non-trivial success values.

**4. Why does the tag comparison need to be constant-time? Is yours really?**
`memcmp` exits at the first mismatch, so the time taken reveals how many leading bytes were correct, and the attacker can recover a valid tag byte by byte (about 8K guesses instead of 2^256). Mine ORs the XOR of all bytes and converts the result to 0/1 without a branch, so its running time depends only on the length. Caveats: a compiler could in principle change that, so for high assurance you check the assembly, and on real hardware there are also power and EM side channels, which I don't address.

**5. Explain anti-rollback. Why raise the counter only after verification, and what if the write fails?**
Old firmware can be genuinely signed and still vulnerable, so a signature check alone allows downgrades. The device stores a monotonic minimum version in OTP/eFuse and rejects anything lower. It is raised only after authentication: otherwise a forged header claiming version `0xFFFFFFFF` would push the counter to the maximum and permanently brick all genuine updates. If the write fails, I still boot, because the image is authentic and not too old. Only future rollback protection is weaker, and the decision struct reports `FS_ERR_MIN_VERSION_WRITE`. I also read the value back, because OTP writes can fail silently.

**6. What happens if power fails in the middle of an update?**
The update goes to the inactive slot, so the running image is untouched. On the next boot the half-written slot either fails the header check (if the header wasn't written) or fails authentication (the rest of the payload is erased `0xFF`). Either way the bootloader falls back to the other slot. If both are bad, it enters recovery instead of running garbage. Demo scenario 5 shows the both-bad case.

**7. Why stream the payload, and how much RAM does verification use?**
MCUs often have far less RAM than the image size. Streaming through HMAC's `update()` with a 256-byte buffer keeps RAM use constant. The test suite checks that the HAL never sees a read larger than 256 bytes. Measured with `-fstack-usage`, the deepest chain is about 1.2 KB of stack on Cortex-M4 (clang, compile-only) and 1.3 KB on x86-64, plus 132 bytes of static buffer. I reduced it by using a 16-word ring buffer for the SHA-256 message schedule (saving 192 bytes) and by moving the log line buffer out of the deep stack frames.

**8. How do you know your SHA-256 and HMAC are correct, and how did you test the bootloader?**
Known-answer tests from NIST/FIPS and RFC 4231 (including the 131-byte key cases that exercise key hashing), plus streaming-equivalence tests for every length 0..300. For the bootloader: negative tests that break exactly one rule at a time and re-sign the image, an exhaustive test that flips every one of 5,312 bits of a signed image and checks both verifiers reject all of them, behavioural tests that count HAL calls to prove the counter is written only after the whole payload was authenticated, and AddressSanitizer + UBSan runs of everything.

**9. Why do you serialise the header byte by byte instead of casting a packed struct?**
Struct layout, padding and byte order are implementation-defined. `__attribute__((packed))` is not standard C, and unaligned 32-bit loads can fault on some Cortex-M cores. Reading bytes and shifting gives the same result on any compiler and CPU, little- or big-endian. Related detail: I cast each byte to `uint32_t` before shifting, because `uint8_t << 24` is done in `int` and can overflow (undefined behaviour). And the size check is `payload_size > slot_size - 64`, not `64 + payload_size > slot_size`, which wraps around for sizes near `0xFFFFFFFF`. The tests include `0xFFFFFFC0` for exactly that reason.

**10. How would you port this to an STM32, and where would the key and counter live?**
Implement four HAL functions: `flash_read` is a bounds-checked copy from memory-mapped flash at `0x0800_0000`; `min_version_read/write` use a thermometer code in the OTP area (one more bit per security version); `log` writes to a UART. The key goes in the bootloader's own sector, protected by write protection and readout protection (RDP level 2 in production, or a TrustZone secure region on L5/U5/H5 parts), with SWD disabled. Then I'd write the jump: set VTOR, load MSP from the vector table, branch to the reset handler. Because A and B are at different addresses, I'd either build twice or copy the verified image to a fixed execution area. I've only run it on the host simulator so far, so measuring real stack, size and boot time on the board would be the first step.

**Bonus: what is TOCTOU here?** Time-of-check to time-of-use: if the firmware runs in place from external SPI flash, an attacker on that bus could serve the genuine bytes while the bootloader verifies and different bytes when the CPU executes. The defence is to copy the image into internal memory, verify the copy, and run that.
