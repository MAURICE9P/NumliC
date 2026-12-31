PYTHON ?= python3
CC = clang
CFLAGS ?= -O2 -std=c11 -Wall -Wextra
LDFLAGS ?= -lm

DRIVER = compiler/numlic_cc.py
RUNTIME = runtime/libnumlic_rt.c
SRC ?= examples/hello_state.nmc
LL_OUT = $(SRC:.nmc=.ll)
OUT ?= numlic_app

.PHONY: all test build clean

all: test

test:
	$(PYTHON) $(DRIVER) --self-test
	$(CC) $(CFLAGS) -c $(RUNTIME) -o build_rt.o
	rm -f build_rt.o
	$(PYTHON) $(DRIVER) examples/hello_state.nmc
	$(CC) $(CFLAGS) $(LL_OUT) $(RUNTIME) $(LDFLAGS) -o numlic_app
	./numlic_app > test_output.txt
	printf 'Hello, Numlic!\n42\nThe compiler said: "ready"\nDone\nHello, Numlic!\n42\n' | cmp - test_output.txt
	rm -f test_output.txt

build:
	$(PYTHON) $(DRIVER) $(SRC)
	$(CC) $(CFLAGS) $(LL_OUT) $(RUNTIME) $(LDFLAGS) -o $(OUT)

clean:
	rm -f *.ll *.o $(OUT) examples/*.ll
