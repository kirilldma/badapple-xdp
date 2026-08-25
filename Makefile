# SPDX-License-Identifier: GPL-2.0
CLANG ?= clang
LLC ?= llc
CC ?= gcc
CFLAGS ?= -O2 -g -Wall -Isrc
BPF_CFLAGS ?= -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 -Isrc -I/usr/include/$(shell uname -m)-linux-gnu

BPF_OBJ = badapple.bpf.o
LOADER_BIN = loader

all: $(BPF_OBJ) $(LOADER_BIN)

$(BPF_OBJ): src/badapple.bpf.c src/badapple_common.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(LOADER_BIN): src/loader.c src/badapple_common.h
	$(CC) $(CFLAGS) $< -lbpf -lelf -lz -o $@

chunks.bin: badapple.mp4
	python3 src/preprocess.py -i badapple.mp4 -o chunks.bin --width 80 --height 30

clean:
	rm -f $(BPF_OBJ) $(LOADER_BIN) chunks.bin

.PHONY: all clean
