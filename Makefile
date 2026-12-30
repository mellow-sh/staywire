CC ?= gcc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror

.PHONY: all test clean

all: build/staywire

build/staywire: src/staywire.c src/swfec.c src/swfec.h src/gf256.h
	mkdir -p build
	$(CC) $(CFLAGS) -Isrc src/staywire.c src/swfec.c -o $@

build/test_swfec: src/test_swfec.c src/swfec.c src/swfec.h src/gf256.h
	mkdir -p build
	$(CC) $(CFLAGS) -Isrc src/test_swfec.c src/swfec.c -o $@

test: build/test_swfec
	./build/test_swfec

clean:
	rm -rf build
