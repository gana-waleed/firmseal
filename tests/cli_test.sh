#!/bin/sh
# cli_test.sh - end-to-end checks of the firmseal command-line tool.
#
# usage: sh tests/cli_test.sh path/to/firmseal work_dir
#
# Runs real commands (keygen, sign, verify, inspect) on real files and
# checks their exit codes: 0 = success, 1 = rejected/failed, 2 = usage.
set -u

TOOL=$1
WORK=$2
PASS=0
FAIL=0

rm -rf "$WORK"
mkdir -p "$WORK"

# expect WANTED_EXIT_CODE "description" command [args...]
expect() {
    want=$1
    desc=$2
    shift 2
    "$@" > "$WORK/last.out" 2>&1
    got=$?
    if [ "$got" -eq "$want" ]; then
        PASS=$((PASS + 1))
        echo "  PASS  $desc"
    else
        FAIL=$((FAIL + 1))
        echo "  FAIL  $desc (exit $got, expected $want)"
        sed 's/^/        /' "$WORK/last.out"
    fi
}

# Overwrite one byte of a file at a given offset (octal escape for printf).
poke() {
    printf "$3" | dd of="$1" bs=1 seek="$2" count=1 conv=notrunc 2>/dev/null
}

echo ""
echo "command-line tool (firmseal)"

# --- usage -------------------------------------------------------------
expect 0 "--help prints usage" "$TOOL" --help
expect 2 "no arguments is a usage error" "$TOOL"
expect 2 "unknown command is a usage error" "$TOOL" frobnicate

# --- keygen ------------------------------------------------------------
expect 0 "keygen creates a key" "$TOOL" keygen "$WORK/device.key"
expect 1 "keygen refuses to overwrite an existing key" \
    "$TOOL" keygen "$WORK/device.key"
expect 0 "keygen creates a second key" "$TOOL" keygen "$WORK/other.key"
expect 1 "two generated keys differ" cmp -s "$WORK/device.key" "$WORK/other.key"
perms=$(ls -l "$WORK/device.key" | cut -c1-10)
expect 0 "key file is private (mode 0600)" test "$perms" = "-rw-------"
size=$(wc -c < "$WORK/device.key" | tr -d ' ')
expect 0 "key file is 64 hex characters + newline" test "$size" = "65"

# --- sign / verify round trip -----------------------------------------
# Deterministic firmware: "FIRMSEAL\n" repeated, 5000 bytes.
yes FIRMSEAL | head -c 5000 > "$WORK/fw.bin"
expect 0 "sign version 3" "$TOOL" sign --key "$WORK/device.key" \
    --version 3 "$WORK/fw.bin" "$WORK/fw.img"
size=$(wc -c < "$WORK/fw.img" | tr -d ' ')
expect 0 "image is 64-byte header + payload" test "$size" = "5064"
expect 0 "verify with the right key" \
    "$TOOL" verify --key "$WORK/device.key" "$WORK/fw.img"
expect 1 "verify with the wrong key is rejected" \
    "$TOOL" verify --key "$WORK/other.key" "$WORK/fw.img"
expect 0 "inspect shows the version" sh -c \
    "\"$TOOL\" inspect \"$WORK/fw.img\" | grep -q 'firmware version: 3'"

# --- tampering ---------------------------------------------------------
cp "$WORK/fw.img" "$WORK/payload.img"
poke "$WORK/payload.img" 164 'Z'          # payload byte 100: 'I' -> 'Z'
expect 1 "one changed payload byte is rejected" \
    "$TOOL" verify --key "$WORK/device.key" "$WORK/payload.img"

cp "$WORK/fw.img" "$WORK/version.img"
poke "$WORK/version.img" 8 '\011'         # fw_version 3 -> 9
expect 1 "raised version field (no re-sign) is rejected" \
    "$TOOL" verify --key "$WORK/device.key" "$WORK/version.img"

cp "$WORK/fw.img" "$WORK/magic.img"
poke "$WORK/magic.img" 0 'X'
expect 1 "bad magic is rejected" \
    "$TOOL" verify --key "$WORK/device.key" "$WORK/magic.img"

head -c 4000 "$WORK/fw.img" > "$WORK/trunc.img"
expect 1 "truncated image is rejected" \
    "$TOOL" verify --key "$WORK/device.key" "$WORK/trunc.img"
cp "$WORK/last.out" "$WORK/trunc.out"  # expect() overwrites last.out
expect 0 "truncation is reported as FS_ERR_TRUNCATED" \
    grep -q FS_ERR_TRUNCATED "$WORK/trunc.out"

cat "$WORK/fw.img" "$WORK/fw.bin" > "$WORK/trailing.img"
expect 1 "image with trailing bytes is rejected" \
    "$TOOL" verify --key "$WORK/device.key" "$WORK/trailing.img"

# --- argument validation ----------------------------------------------
expect 2 "--version -1 is refused" "$TOOL" sign --key "$WORK/device.key" \
    --version -1 "$WORK/fw.bin" "$WORK/x.img"
expect 2 "--version 4294967296 is refused" "$TOOL" sign \
    --key "$WORK/device.key" --version 4294967296 "$WORK/fw.bin" "$WORK/x.img"
expect 2 "--version 12abc is refused" "$TOOL" sign --key "$WORK/device.key" \
    --version 12abc "$WORK/fw.bin" "$WORK/x.img"
expect 0 "--version 4294967295 is accepted" "$TOOL" sign \
    --key "$WORK/device.key" --version 4294967295 "$WORK/fw.bin" "$WORK/x.img"
expect 2 "sign without --key is a usage error" \
    "$TOOL" sign --version 1 "$WORK/fw.bin" "$WORK/x.img"
printf 'abcd\n' > "$WORK/short.key"
expect 1 "malformed key file is refused" "$TOOL" sign \
    --key "$WORK/short.key" --version 1 "$WORK/fw.bin" "$WORK/x.img"

# --- edge cases --------------------------------------------------------
: > "$WORK/empty.bin"
expect 0 "empty firmware can be signed" "$TOOL" sign \
    --key "$WORK/device.key" --version 1 "$WORK/empty.bin" "$WORK/empty.img"
expect 0 "empty firmware verifies" \
    "$TOOL" verify --key "$WORK/device.key" "$WORK/empty.img"
expect 1 "inspect rejects a non-FirmSeal file" "$TOOL" inspect "$WORK/fw.bin"
expect 1 "missing input file is an error" \
    "$TOOL" verify --key "$WORK/device.key" "$WORK/does-not-exist.img"

echo ""
echo "CLI tests: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
