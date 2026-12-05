CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
PKG_CFLAGS := $(shell pkg-config --cflags libgenesis)
PKG_LIBS := $(shell pkg-config --libs libgenesis)

SRCS := $(sort $(wildcard *.c))
BINS := $(SRCS:.c=)

.PHONY: all test clean

all: $(BINS)

%: %.c
	$(CC) $(CFLAGS) $(PKG_CFLAGS) $< $(PKG_LIBS) -o $@

test: all
	@for bin in $(BINS); do \
		echo "=== ./$$bin ==="; \
		./$$bin || exit 1; \
	done

clean:
	rm -f $(BINS)
