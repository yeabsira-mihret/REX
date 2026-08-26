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
      src/disasm.c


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

# Run the regression/smoke test suite (requires python3)
test: all
	python3 tests/run_tests.py
