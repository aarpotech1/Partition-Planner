CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra
LDLIBS += -lcrypto

.PHONY: all test clean

all: exec/runner

exec/runner: exec/runner.c exec/plan.c exec/plan.h exec/progress.c exec/progress.h
	$(CC) $(CFLAGS) -o $@ exec/runner.c exec/plan.c exec/progress.c $(LDLIBS)

test:
	bash test.sh

clean:
	rm -f exec/runner
