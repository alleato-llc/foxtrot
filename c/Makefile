# foxtrot (C): a from-scratch ChaCha-Poly1305 AEAD family. Standard library only, no
# third-party crypto and no external dependencies (no pkg-config). Builds the static
# library libfoxtrot.a, the foxtrot and signet CLIs, and the test runner.

CC ?= cc
CFLAGS ?= -std=c17 -O2 -Wall -Wextra
CFLAGS += -Iinclude

# The primitives plus the AEAD are freestanding-safe. The FXS1 streaming layer
# (src/stream.c) is hosted (it frames the AEAD for the CLI) but does not itself pull
# in malloc/stdio, so it ships in the same static library.
LIB_SRCS := src/chacha.c src/poly1305.c src/chacha20poly1305.c src/stream.c src/secretstream.c
LIB_OBJS := $(LIB_SRCS:.c=.o)

all: foxtrot signet

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

libfoxtrot.a: $(LIB_OBJS)
	ar rcs $@ $^

foxtrot: src/cli_foxtrot.o libfoxtrot.a
	$(CC) $(CFLAGS) $< -L. -lfoxtrot -o $@

signet: src/cli_signet.o libfoxtrot.a
	$(CC) $(CFLAGS) $< -L. -lfoxtrot -o $@

tests/test_foxtrot: tests/test_foxtrot.c libfoxtrot.a
	$(CC) $(CFLAGS) $< -L. -lfoxtrot -o $@

test: tests/test_foxtrot
	./tests/test_foxtrot

# Prove the primitives (ChaCha, Poly1305, and the AEAD construction) build with no
# hosted runtime: -ffreestanding compiles them with no OS and no allocator, depending
# only on the freestanding headers (<stddef.h>/<stdint.h>). The CLIs and file I/O,
# which need malloc/FILE, are intentionally excluded; this mirrors dorado's
# freestanding target (the primitives are portable; the CLI is not).
FREESTANDING_CFLAGS := -std=c17 -ffreestanding -O2 -Wall -Wextra -Iinclude
freestanding:
	@for f in chacha poly1305 chacha20poly1305; do \
		$(CC) $(FREESTANDING_CFLAGS) -c src/$$f.c -o /dev/null && echo "  $$f.c: freestanding OK" || exit 1; \
	done

clean:
	rm -f $(LIB_OBJS) src/cli_foxtrot.o src/cli_signet.o libfoxtrot.a \
		foxtrot signet tests/test_foxtrot

.PHONY: all test freestanding clean
