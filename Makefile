CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra
LDLIBS += -lcrypto

.PHONY: all test clean

all: exec/runner

exec/runner: exec/runner.c
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

test: exec/runner
	bash test.sh

clean:
	rm -f exec/runner
