# REX - Reverse Engineering Explorer
# Copyright 2026 Yeabsira Mihret
# SPDX-License-Identifier: Apache-2.0


CC = gcc
CFLAGS = -O2 -std=c11 -Wall -Wextra -I./include
LIBS = -lcrypto -lm
TARGET = rex_core

SRC = src/main.c \
      src/file.c \
      src/hash.c \
      src/entropy.c \
      src/strings.c \
      src/detect.c \
      src/elf.c \
      src/pe.c \
      src/xor.c \
      src/obfuscation.c \
      src/json.c \
      src/yara_scan.c \
      src/disasm.c \
      src/elf_symbols.c \
      src/carve.c \
      src/functions.c


# Enable optional features
# make CAPSTONE=1 YARA=1
ifdef CAPSTONE
CFLAGS += -DWITH_CAPSTONE
LIBS += -lcapstone
endif

ifdef YARA
CFLAGS += -DWITH_YARA
LIBS += -lyara
endif

.PHONY: all clean test

all: $(TARGET)

$(TARGET): $(SRC:.c=.o)
	$(CC) $(CFLAGS) -o $@ $^ $(LIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f src/*.o $(TARGET)

install:
	cp $(TARGET) /usr/local/bin/

# For development
rebuild: clean all

# Windows (MSYS2/MinGW) convenience build.
#
# Prefer DYNAMIC OpenSSL linking on Windows: with some mingw64 toolchains,
# `-static -lcrypto` produces an image the Windows loader rejects with
# ERROR_FILE_CORRUPT (WinError 1392 / "cannot execute") even though ordinary
# static binaries work fine. Linking against the import library and shipping
# C:/msys64/mingw64/bin/libcrypto-3-x64.dll beside rex_core.exe is reliable.
winbuild:
	$(CC) $(CFLAGS) $(SRC) -o rex_core.exe -LC:/msys64/mingw64/lib -lcrypto -lm

# Run the regression/smoke test suite (requires python3)
test: all
	python3 tests/run_tests.py
