# FirmSeal threat model

This document says what FirmSeal protects, against whom, and where its protection stops. It is written for the design as it exists now: HMAC-SHA256 tags, A/B slots, and a monotonic anti-rollback counter, tested on a host simulator only.

## 1. System overview

```text
 build machine --(signed image)--> update channel --> device flash (slot A / slot B)
   holds KEY                       (OTA, USB, UART)         |
                                                            v
                                     immutable bootloader + FirmSeal library
                                     reads KEY and MIN_VERSION from protected storage
                                     -> boots one slot, or enters recovery
```

## 2. Assets

| Asset | Why it matters | Protected by FirmSeal? |
|-------|----------------|------------------------|
| **Integrity of the firmware that runs** | Code running on the device controls its hardware and data | Yes: every image is authenticated before it boots |
| **Freshness (no downgrade)** | Old genuine firmware can contain known, fixed vulnerabilities | Yes: monotonic minimum version, raised after a successful boot |
| **Device availability** | A device that never boots is a brick | Partly: A/B fallback survives one bad slot; recovery mode when both are bad |
| **The signing / verification key** | Whoever has it can make images every device accepts | Not by FirmSeal itself: it depends on where the board stores the key (see PORTING.md) |
| **The anti-rollback counter** | If it can be lowered, rollback protection is gone | Not by FirmSeal itself: it must live in OTP / eFuse / a secure element |
| **Confidentiality of the firmware** | Reverse engineering, IP theft, finding bugs | **No.** Images are not encrypted |

## 3. Adversaries

| ID | Adversary | Capabilities | In scope? |
|----|-----------|--------------|-----------|
| A1 | **Network attacker** | Intercepts or modifies updates in transit; serves arbitrary update files | Yes |
| A2 | **Malicious or compromised update server** (without the key) | Delivers any file it wants, including old genuine images | Yes |
| A3 | **Local attacker with flash write access** | Writes arbitrary bytes to the application slots (exposed DFU/UART loader, external SPI flash) but cannot change the bootloader or OTP | Yes |
| A4 | **Accidents** | Power loss during an update, flash bit rot, interrupted downloads | Yes (availability) |
| A5 | **Hardware lab attacker** | Voltage/clock glitching, power/EM side-channel analysis, decapping, flash readout | **No** |
| A6 | **Insider or attacker holding the key** | Signs arbitrary firmware | **No.** By definition they can sign. Mitigation is key management and asymmetric signatures |
| A7 | **Attacker who can rewrite the bootloader or the OTP counter** | Replaces the root of trust | **No.** Hardware write protection is a precondition |

## 4. Entry points

1. **Update channel** (OTA download, USB DFU, UART loader) delivers image bytes to an application slot. *(A1, A2)*
2. **Direct flash access** to the slot regions (external SPI flash bus, an exposed programming interface with the bootloader locked). *(A3)*
3. **Image header fields**: magic, versions, size and flags are attacker-controlled input to the parser. *(A1-A3)*
4. **Timing of the verification**, observable as boot time or on debug pins. *(A1-A3, remotely only in theory)*
5. **Key storage and counter storage**, through the HAL. *(A5, A7: out of scope)*
6. **The build/signing machine**, which holds the key. *(A6: out of scope)*

## 5. Trust assumptions

FirmSeal is only as strong as these assumptions. None of them is enforced by the library itself:

- The bootloader code (including FirmSeal) is **immutable**: in ROM, or in flash protected by hardware write protection that application code cannot remove.
- The **key is secret**: it is never readable by application code or over a debug port (read-out protection on, JTAG/SWD disabled in production).
- The **min-version storage is monotonic in hardware** (OTP bits, eFuses, a secure-element counter), so software cannot lower it.
- The **HAL is correct**: `flash_read` returns the bytes actually stored, and errors are reported, not hidden.
- The image is **executed from the same memory it was verified in**, and that memory cannot change between verification and execution (see TOCTOU below).

## 6. What is protected and what is not

**Protected (within the assumptions):**

- Modified payload, header or tag (any single bit; tested exhaustively for a 664-byte image).
- Images signed with a different key.
- Downgrade to an older genuine image, including the "corrupt the newer image so the fallback boots the old one" variant.
- A fake high version number used to poison the counter: the counter only moves after authentication.
- Malformed headers: bad magic, unknown header version, unknown flags, non-zero reserved bytes, oversized or wrap-around `payload_size`.
- Half-written images after power loss: they fail authentication and the other slot or recovery takes over.
- Remote timing attacks on the tag comparison (constant-time compare).

**Not protected:**

- **Key extraction.** With HMAC the device stores the signing secret. One extracted key lets an attacker sign firmware for every device that shares it. Asymmetric signatures (Ed25519/ECDSA) remove this risk. It is the top roadmap item.
- **Fault injection.** A well-timed glitch can skip the `if (!fs_ct_equal(...))` branch or corrupt the status variable. There are no redundant checks or glitch countermeasures.
- **Side channels on the key.** The software SHA-256 has no data-dependent branches or table lookups indexed by secret data, but power/EM analysis of HMAC on a real chip is out of scope.
- **Confidentiality.** Firmware is stored and sent in plaintext.
- **Denial of service by a flash writer (A3).** Someone who can write both slots can always erase them, and the device ends up in recovery. FirmSeal guarantees "no bad code runs", not "something always runs".
- **TOCTOU with external flash.** If the payload is executed in place from external flash, an attacker on the bus could serve genuine bytes during verification and malicious bytes during execution.
- **Bugs in the application.** Secure boot guarantees that the code is authentic, not that it is correct.

## 7. Mitigations table

| Threat | Mitigation | Where in the code | Evidence |
|--------|------------|-------------------|----------|
| Tampered payload or header | HMAC-SHA256 over header bytes 0..31 and the full payload; boot only on a tag match | `fs_boot_authenticate()` in `src/boot.c` | `test_exhaustive_single_bit_flips` (5,312 flips, 0 accepted); demo scenario 2 |
| Forged image (wrong key) | Same tag check; the attacker lacks the key | `src/boot.c`, `src/crypto/hmac_sha256.c` | `test_wrong_key_rejected*`; demo scenario 4 |
| Tag forgery by timing | Constant-time comparison, no early exit | `fs_ct_equal()` in `src/crypto/ct.c` | `test_ct_equal`; code review |
| Length-extension style forgery | HMAC construction instead of `SHA256(key ‖ data)` | `src/crypto/hmac_sha256.c` | RFC 4231 vectors |
| Rollback to an old genuine image | Reject `fw_version < min_version` before booting | `fs_boot_check_header()` | `test_rollback_rejected`; demo scenario 3 |
| Rollback via forced fallback | The rollback rule applies to every slot, including the fallback | `fs_boot_check_header()` | `test_fallback_is_not_a_downgrade_path`; demo scenario 3 |
| Counter poisoning with a fake high version | Raise the counter only after authentication, then read it back | `fs_boot_accept()` | `test_wrong_key_rejected_and_counter_untouched`, `test_min_version_raised_only_after_success` |
| Unreadable counter | Fail closed: boot nothing | `fs_boot_select()` | `test_min_read_failure_fails_closed` |
| Malformed or hostile header | Strict parser, each field validated before use, overflow-safe size check | `fs_image_parse_header()` in `src/image.c` | `test_oversized_size_field_rejected`, `test_bad_*`, `test_unknown_flags_rejected` |
| Buffer overflow in the parser or streaming loop | Fixed buffers, bounds derived from validated sizes; the sanitizer build runs every test | `src/image.c`, `src/boot.c` | `make asan` (ASan + UBSan) clean |
| Power loss during an update | A/B slots: fall back to the intact slot; recovery if neither is valid | `fs_boot_select()` | `test_fallback_when_preferred_tampered`; demo scenario 5 |
| Key-derived data left in RAM for the application | Wipe the HMAC state and the computed tag with volatile stores | `fs_secure_zero()` calls in `src/boot.c`, `src/crypto/*.c` | `test_secure_zero`; code review |
| Key extraction (physical) | **Not mitigated.** Planned: Ed25519, so the device stores only a public key | n/a | n/a |
| Fault injection, side channels | **Not mitigated** | n/a | n/a |

## 8. Residual risks and recommended next steps

1. Replace HMAC with **Ed25519** signatures (public key on the device, private key in an HSM or offline signer).
2. Add **glitch hardening**: verify twice, use non-trivial "success" constants instead of 0/1, and check that the control flow actually reached the verification.
3. For external flash, **copy to internal RAM/flash and verify the copy**, or use encryption plus authentication.
4. Use **trial boot + application confirmation** before raising the counter, so a broken but genuine update can still be rolled back once.
5. Have the design and code **reviewed by someone else** and run it on real hardware.
