# FirmSeal - secure boot & firmware-update verification for microcontrollers
#
#   make           build the host tool, the simulator demo and the tests
#   make test      run the unit tests and the command-line tool tests
#   make asan      the same, built with AddressSanitizer + UBSan
#   make demo      run the flash-simulator secure-boot scenarios
#   make size      device-side footprint (crypto + image + boot) at -Os
#   make size-arm  optional: same code cross-compiled for Cortex-M4 with
#                  clang (compile only, not linked, not run on hardware)
#   make clean     remove build/
#
# Every target compiles straight from the sources (no intermediate object
# files): the project is small and this keeps the Makefile easy to read.

CC       = gcc
CFLAGS   = -std=c99 -O2 -Wall -Wextra -Wpedantic -Werror
CPPFLAGS = -Isrc -Isim
BUILD    = build

# Code that would run on the microcontroller.
DEVICE_SRC = src/crypto/sha256.c src/crypto/hmac_sha256.c src/crypto/ct.c \
             src/status.c src/image.c src/boot.c
# Host-only code.
SIM_SRC    = sim/flash_sim.c
TEST_SRC   = tests/harness.c tests/test_main.c tests/test_crypto.c \
             tests/test_image.c tests/test_boot.c tests/test_tamper.c
HEADERS    = $(wildcard src/*.h src/crypto/*.h sim/*.h tests/*.h)

TOOL  = $(BUILD)/firmseal
DEMO  = $(BUILD)/fs_demo
TESTS = $(BUILD)/fs_tests

.PHONY: all test asan demo size size-arm clean

all: $(TOOL) $(DEMO) $(TESTS)

$(BUILD):
	mkdir -p $(BUILD)

$(TOOL): tools/firmseal.c $(DEVICE_SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tools/firmseal.c $(DEVICE_SRC)

$(DEMO): sim/demo.c $(SIM_SRC) $(DEVICE_SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ sim/demo.c $(SIM_SRC) $(DEVICE_SRC)

$(TESTS): $(TEST_SRC) $(SIM_SRC) $(DEVICE_SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(TEST_SRC) $(SIM_SRC) $(DEVICE_SRC)

test: $(TESTS) $(TOOL)
	$(TESTS)
	sh tests/cli_test.sh $(TOOL) $(BUILD)/cli_test

demo: $(DEMO)
	@$(DEMO)

# ---- Sanitizers --------------------------------------------------------
# AddressSanitizer: out-of-bounds accesses, use-after-free, leaks.
# UBSan: undefined behaviour (signed overflow, oversized shifts, ...).
# -fno-sanitize-recover=all makes the first finding abort the program, so
# a finding can never scroll by unnoticed.
ASAN_DIR   = $(BUILD)/asan
ASAN_FLAGS = -std=c99 -O1 -g -fno-omit-frame-pointer \
             -fsanitize=address,undefined -fno-sanitize-recover=all \
             -Wall -Wextra -Wpedantic -Werror

asan: | $(BUILD)
	mkdir -p $(ASAN_DIR)
	$(CC) $(CPPFLAGS) $(ASAN_FLAGS) -o $(ASAN_DIR)/fs_tests \
	    $(TEST_SRC) $(SIM_SRC) $(DEVICE_SRC)
	$(CC) $(CPPFLAGS) $(ASAN_FLAGS) -o $(ASAN_DIR)/fs_demo \
	    sim/demo.c $(SIM_SRC) $(DEVICE_SRC)
	$(CC) $(CPPFLAGS) $(ASAN_FLAGS) -o $(ASAN_DIR)/firmseal \
	    tools/firmseal.c $(DEVICE_SRC)
	$(ASAN_DIR)/fs_tests
	$(ASAN_DIR)/fs_demo > $(ASAN_DIR)/demo.log
	tail -n 1 $(ASAN_DIR)/demo.log
	sh tests/cli_test.sh $(ASAN_DIR)/firmseal $(ASAN_DIR)/cli_test
	@echo "asan: tests, demo and CLI tests ran with no sanitizer findings"

# ---- Footprint ---------------------------------------------------------
# Compiles ONLY the device-side sources at -Os, one object per file, and
# prints `size` output plus per-function stack usage (-fstack-usage).
# If arm-none-eabi-gcc is installed it is used for a Cortex-M4 build;
# otherwise the host compiler is used, which is only an approximation of
# MCU code size (x86-64 instructions are not Thumb-2 instructions).
# -fno-stack-protector and -fno-asynchronous-unwind-tables: Ubuntu's gcc
# turns both on by default, a bare-metal build has neither, so leaving
# them on would count bytes an MCU image would not contain.
SIZE_DIR   = $(BUILD)/size
SIZE_FLAGS = -std=c99 -Os -Wall -Wextra -Wpedantic -Werror \
             -ffunction-sections -fdata-sections -fstack-usage \
             -fno-stack-protector -fno-asynchronous-unwind-tables
ARM_GCC   := $(shell command -v arm-none-eabi-gcc 2>/dev/null)

ifneq ($(ARM_GCC),)
SIZE_CC     = arm-none-eabi-gcc
SIZE_TARGET = -mcpu=cortex-m4 -mthumb
SIZE_TOOL   = arm-none-eabi-size
SIZE_LABEL  = arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -Os
else
SIZE_CC     = $(CC)
# x86-64 leaf functions may use the 128-byte "red zone" below the stack
# pointer, which -fstack-usage does not count; MCUs have no red zone, so
# disable it (only if this compiler knows the option) for honest numbers.
SIZE_TARGET = $(shell $(CC) -mno-red-zone -E -x c /dev/null \
                  > /dev/null 2>&1 && echo -mno-red-zone)
SIZE_TOOL   = size
SIZE_LABEL  = host $(CC) -Os on x86-64 (approximation; arm-none-eabi-gcc not found)
endif

# $(call print_stack,DIR): list every function's stack frame from the .su
# files in DIR as "name bytes kind", largest first.
define print_stack
	@echo ""
	@echo "Stack frame per function in bytes (-fstack-usage), largest first:"
	@cat $(1)/*.su | awk -F'\t' '{ n = split($$1, p, ":"); \
	    printf "  %-24s %5d  %s\n", p[n], $$2, $$3 }' | sort -k2 -n -r
	@echo ""
	@echo "Streaming buffer: FS_BOOT_CHUNK_SIZE = $(CHUNK) bytes (stack array in fs_boot_authenticate)"
endef
CHUNK = $(shell sed -n 's/^\#define FS_BOOT_CHUNK_SIZE \([0-9]*\)u.*/\1/p' src/boot.h)

size: | $(BUILD)
	@mkdir -p $(SIZE_DIR)
	@rm -f $(SIZE_DIR)/*.o $(SIZE_DIR)/*.su
	@echo "Device-side footprint: crypto + image + boot (no host tool)"
	@echo "Compiler: $(SIZE_LABEL)"
	@for f in $(DEVICE_SRC); do \
	    $(SIZE_CC) $(CPPFLAGS) $(SIZE_FLAGS) $(SIZE_TARGET) -c $$f \
	        -o $(SIZE_DIR)/$$(basename $$f .c).o || exit 1; \
	done
	@$(SIZE_TOOL) -t $(SIZE_DIR)/*.o
	$(call print_stack,$(SIZE_DIR))

# Optional extra data point: clang can target Cortex-M4 without a separate
# toolchain. -ffreestanding works because the device code only includes
# <stdint.h> and <stddef.h>. Objects are compiled, never linked or run.
SIZE_ARM_DIR = $(BUILD)/size-arm
CLANG_ARM    = clang --target=arm-none-eabi -mcpu=cortex-m4 -mthumb \
               -ffreestanding -std=c99 -Os -Wall -Wextra -Wpedantic -Werror \
               -ffunction-sections -fdata-sections -fstack-usage

size-arm: | $(BUILD)
	@command -v clang > /dev/null || { echo "size-arm needs clang"; exit 1; }
	@mkdir -p $(SIZE_ARM_DIR)
	@rm -f $(SIZE_ARM_DIR)/*.o $(SIZE_ARM_DIR)/*.su
	@echo "Device-side footprint: crypto + image + boot (no host tool)"
	@echo "Compiler: clang --target=arm-none-eabi -mcpu=cortex-m4 -mthumb -Os (compile only, not linked or run)"
	@for f in $(DEVICE_SRC); do \
	    $(CLANG_ARM) $(CPPFLAGS) -c $$f \
	        -o $(SIZE_ARM_DIR)/$$(basename $$f .c).o || exit 1; \
	done
	@if command -v llvm-size > /dev/null; then \
	    llvm-size -t $(SIZE_ARM_DIR)/*.o; \
	else \
	    size -t $(SIZE_ARM_DIR)/*.o; \
	fi
	$(call print_stack,$(SIZE_ARM_DIR))

clean:
	rm -rf $(BUILD)
